"""Huấn luyện GraphSAGE + GATv2 từ FCG DikeDataset, chia dữ liệu trước khi chuẩn hóa."""

import argparse
import copy
import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

import torch
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, matthews_corrcoef, roc_auc_score
from torch_geometric.loader import DataLoader

from graph_features import FEATURES, graph_fingerprint, normalize, read_fcg, to_graph
from scanner import SAGEGATv2


ROOT = Path(__file__).resolve().parent
EXTERNAL_TEST = {
    "0d4391dff5042019739e753b18b7d79627ecc59e2c52b0ea681a484267f33004",
    "3519c802164ad7fbb26b86834083ecc83039f05fdd2915a8e54091461629b08a",
}


def load_data(max_nodes, holdout_hashes):
    graphs = ROOT / "data" / "graphs"
    if not graphs.is_dir():
        graphs = ROOT.parent / "DuLieu" / "DikeDataset" / "graphs"
    groups = defaultdict(list)
    with (ROOT / "data" / "samples_map.csv").open(encoding="utf-8-sig", newline="") as stream:
        labels = {row["hash"].lower(): int(row["label"]) for row in csv.DictReader(stream)}
    for sha256, label in sorted(labels.items()):
        nodes_path = graphs / f"{sha256}_nodes.csv"
        edges_path = graphs / f"{sha256}_edges.csv"
        if not nodes_path.is_file() or not edges_path.is_file():
            continue
        try:
            nodes, edges = read_fcg(nodes_path, edges_path)
            graph = to_graph(nodes, edges, max_nodes)
        except ValueError:
            continue
        graph.y = torch.tensor([label], dtype=torch.long)
        graph.sha256 = sha256
        graph.full_nodes = len(nodes)
        groups[graph_fingerprint(graph)].append(graph)

    unique = []
    duplicates = conflicts = held_back = 0
    for graphs_in_group in groups.values():
        if any(graph.sha256 in holdout_hashes for graph in graphs_in_group):
            held_back += len(graphs_in_group)
        elif len({int(graph.y.item()) for graph in graphs_in_group}) > 1:
            conflicts += len(graphs_in_group)
        else:
            unique.append(graphs_in_group[0])
            duplicates += len(graphs_in_group) - 1
    info = {
        "labelled_hashes": len(labels),
        "usable_unique_graphs": len(unique),
        "duplicate_graphs_removed": duplicates,
        "conflicting_label_graphs_removed": conflicts,
        "external_graphs_removed": held_back,
        "external_hashes_reserved": sorted(holdout_hashes),
    }
    return unique, info


def split_data(graphs, seed):
    rng = random.Random(seed)
    train, validation, test = [], [], []
    for label in (0, 1):
        group = [graph for graph in graphs if int(graph.y.item()) == label]
        if len(group) < 10:
            raise ValueError(f"Không đủ FCG cho nhãn {label}")
        rng.shuffle(group)
        n = max(1, round(len(group) * 0.15))
        test.extend(group[:n])
        validation.extend(group[n:2 * n])
        train.extend(group[2 * n:])
    return train, validation, test


def evaluate(model, loader, device):
    actual, scores = [], []
    model.eval()
    with torch.inference_mode():
        for batch in loader:
            actual.extend(batch.y.tolist())
            scores.extend(model(batch.to(device)).softmax(dim=1)[:, 1].cpu().tolist())
    predicted = [int(probability > 0.5) for probability in scores]
    tn, fp, fn, tp = confusion_matrix(actual, predicted, labels=[0, 1]).ravel()
    return {
        "accuracy": float(accuracy_score(actual, predicted)),
        "macro_f1": float(f1_score(actual, predicted, average="macro")),
        "mcc": float(matthews_corrcoef(actual, predicted)),
        "auc": float(roc_auc_score(actual, scores)),
        "malware_recall": float(tp / (tp + fn)),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }, scores


def write_csv(path, header, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(header)
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--epochs", type=int, default=22)
    parser.add_argument("--patience", type=int, default=6)
    parser.add_argument("--max-nodes", type=int, default=1536)
    parser.add_argument("--hidden", type=int, default=32)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--holdout-hash", action="append", default=[])
    args = parser.parse_args()
    if min(args.epochs, args.patience, args.hidden) < 1 or args.max_nodes < 2:
        parser.error("Cần epochs, patience và hidden dương và max-nodes >= 2")

    torch.manual_seed(args.seed)
    torch.set_num_threads(3)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    holdout = EXTERNAL_TEST.union(value.lower() for value in args.holdout_hash)
    holdout.update(r["sha256"] for r in json.loads((out / "malwarebazaar_cases.json").read_text(encoding="utf-8-sig")))
    manifest = ROOT / "data" / "pe_holdout.csv"
    if manifest.is_file():
        with manifest.open(encoding="utf-8-sig", newline="") as stream:
            holdout.update(row["sha256"].lower() for row in csv.DictReader(stream))
    print(f"Loading Dike graphs on {device}", flush=True)
    data, info = load_data(args.max_nodes, holdout)
    train, validation, test = split_data(data, args.seed)
    with (ROOT/"results/baseline/dataset_split.csv").open(encoding="utf-8-sig") as f:
        assert {g.sha256 for g in train} == {r["sha256"] for r in csv.DictReader(f) if r["split"]=="train"}
    features = torch.cat([graph.x for graph in train])
    mean, std = features.mean(dim=0), features.std(dim=0).clamp_min(1e-6)
    del features
    splits = {"train": train, "validation": validation, "test": test}
    for graph in data:
        normalize(graph, mean, std)
    counts = {name: dict(Counter(int(g.y.item()) for g in split))
              for name, split in splits.items()}
    write_csv(out / "dataset_split.csv",
              ["sha256", "label", "split", "fcg_nodes", "gnn_nodes"],
              ((g.sha256, int(g.y.item()), name, g.full_nodes, g.num_nodes)
               for name, split in splits.items() for g in split))
    print(f"Dataset: {info}; split counts: {counts}", flush=True)

    model = SAGEGATv2(len(FEATURES), args.hidden, 2).to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=0.002, weight_decay=1e-4)
    train_loader = DataLoader(train, batch_size=16, shuffle=True)
    val_loader = DataLoader(validation, batch_size=16)
    test_loader = DataLoader(test, batch_size=16)
    best, best_state, best_epoch, history = -2.0, None, 0, []
    for epoch in range(1, args.epochs + 1):
        model.train()
        total = 0.0
        for batch in train_loader:
            batch = batch.to(device)
            optimizer.zero_grad(set_to_none=True)
            loss = torch.nn.functional.cross_entropy(model(batch), batch.y, weight=torch.tensor([1., 4.], device=device), label_smoothing=0.02)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 5.0)
            optimizer.step()
            total += loss.item() * batch.num_graphs
        metrics, val_scores = evaluate(model, val_loader, device)
        history.append({"epoch": epoch, "loss": total / len(train), "validation": metrics})
        print(f"Epoch {epoch:02d}: loss {total / len(train):.4f}, "
              f"val MCC {metrics['mcc']:.4f}, val malware recall {metrics['malware_recall']:.4f}",
              flush=True)
        if metrics["mcc"] > best:
            best, best_epoch = metrics["mcc"], epoch
            best_state = copy.deepcopy(model.state_dict())
            write_csv(out / "validation.csv", ["label","score"], [(int(g.y.item()),s) for g,s in zip(validation,val_scores)])
        if epoch - best_epoch >= args.patience:
            break

    model.load_state_dict(best_state)
    metrics, scores = evaluate(model, test_loader, device)
    write_csv(out / "test_predictions.csv", ["sha256", "label", "prediction", "p_malicious"],
              ((graph.sha256, int(graph.y.item()), int(probability > 0.5), probability)
               for graph, probability in zip(test, scores)))
    results = {"configuration": vars(args), "dataset": info, "split_counts": counts,
               "best_epoch": best_epoch, "internal_test": metrics, "history": history}
    (out / "training_metrics.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    checkpoint = {"state_dict": {key: tensor.cpu() for key, tensor in best_state.items()},
                  "mean": mean, "std": std, "hidden": args.hidden, "max_nodes": args.max_nodes,
                  "n_train": len(train), "best_epoch": best_epoch}
    temp = ROOT / "model.pt.tmp"
    torch.save(checkpoint, temp)
    temp.replace(ROOT / "model.pt")
    print(f"Best epoch {best_epoch}, internal test: {json.dumps(metrics)}", flush=True)


if __name__ == "__main__":
    main()





