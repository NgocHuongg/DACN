import argparse
import csv
import json
import logging
import os
import warnings

# Tat log phu cua thu vien angr truoc khi import (Unicorn khong anh huong den phan tich tinh)
logging.disable(logging.ERROR)
warnings.filterwarnings("ignore")

import angr
import networkx as nx


def extract_fcg(pe_path):
    proj = angr.Project(pe_path, auto_load_libs=False)
    cfg = proj.analyses.CFGFast(normalize=True, data_references=False)
    funcs = cfg.functions
    cg = funcs.callgraph

    nodes = {}
    api_calls = {}
    for addr, func in funcs.items():
        n_callsites = len(func.get_call_sites())
        n_api = 0
        apis = set()
        for site in func.get_call_sites():
            tgt = func.get_call_target(site)
            if tgt is not None and tgt in funcs:
                tf = funcs[tgt]
                # hàm import (IAT/simprocedure) coi như API ngoài
                if tf.is_plt or tf.is_simprocedure:
                    n_api += 1
                    apis.add(tf.name)
        nodes[addr] = {
            "addr": hex(addr),
            "name": func.name,
            "size_bytes": func.size,
            "n_blocks": len(func.block_addrs_set),
            "n_callsites": n_callsites,
            "n_api_calls": n_api,
            "is_plt": int(func.is_plt),
            "is_sim": int(func.is_simprocedure),
        }
        api_calls[addr] = sorted(apis)

    in_deg = dict(cg.in_degree())
    out_deg = dict(cg.out_degree())
    for addr in nodes:
        nodes[addr]["in_degree"] = int(in_deg.get(addr, 0))
        nodes[addr]["out_degree"] = int(out_deg.get(addr, 0))
        nodes[addr]["api_names"] = ";".join(api_calls[addr][:10])

    edges = [
        {"caller": hex(u), "callee": hex(v),
         "caller_name": nodes[u]["name"], "callee_name": nodes[v]["name"]}
        for u, v in cg.edges() if u in nodes and v in nodes
    ]
    return proj, nodes, edges


def draw_fcg(nodes, edges, out_png, title, max_labels=25):
    # vẽ đồ thị bằng matplotlib, chỉ ghi tên cho các nút có bậc cao nhất
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    g = nx.DiGraph()
    addr2name = {}
    for a, n in nodes.items():
        g.add_node(a)
        addr2name[a] = n["name"]
    for e in edges:
        g.add_edge(int(e["caller"], 16), int(e["callee"], 16))

    deg = dict(g.degree())
    top = sorted(deg, key=deg.get, reverse=True)[:max_labels]
    labels = {a: addr2name[a][:18] for a in top}

    plt.figure(figsize=(13, 10))
    pos = nx.spring_layout(g, k=0.35, seed=42, iterations=60)
    sizes = [40 + 22 * deg[a] for a in g.nodes()]
    nx.draw_networkx_nodes(g, pos, node_size=sizes, node_color="#4C72B0",
                           alpha=0.85, linewidths=0.5, edgecolors="#1f3552")
    nx.draw_networkx_edges(g, pos, arrows=True, arrowsize=8, width=0.5,
                           alpha=0.45, edge_color="#666666",
                           connectionstyle="arc3,rad=0.08")
    nx.draw_networkx_labels(g, pos, labels=labels, font_size=6.5,
                            font_color="white", font_weight="bold")
    plt.title(title, fontsize=11)
    plt.axis("off")
    plt.tight_layout()
    plt.savefig(out_png, dpi=160)
    plt.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pe_file")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "output"))
    ap.add_argument("--draw", action="store_true", help="Vẽ ảnh FCG (cần cài matplotlib)")
    args = ap.parse_args()

    pe_path = os.path.abspath(args.pe_file)
    out_dir = os.path.abspath(args.out)
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.splitext(os.path.basename(pe_path))[0]

    print(f"[+] Chạy angr CFGFast trên: {pe_path}")
    proj, nodes, edges = extract_fcg(pe_path)
    print(f"[+] Số hàm: {len(nodes)} | Số cạnh lời gọi: {len(edges)}")

    nodes_csv = os.path.join(out_dir, f"{base}_nodes.csv")
    with open(nodes_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(nodes[next(iter(nodes))].keys()))
        w.writeheader()
        for a in sorted(nodes):
            w.writerow(nodes[a])

    edges_csv = os.path.join(out_dir, f"{base}_edges.csv")
    with open(edges_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["caller", "callee", "caller_name", "callee_name"])
        w.writeheader()
        w.writerows(edges)

    # thống kê nhanh để ghi vào báo cáo
    g = nx.DiGraph()
    for e in edges:
        g.add_edge(e["caller_name"], e["callee_name"])
    stats = {
        "pe_file": pe_path,
        "arch": proj.arch.name,
        "n_functions": len(nodes),
        "n_edges": len(edges),
        "n_api_refs": sum(1 for n in nodes.values() if n["n_api_calls"] > 0),
        "avg_blocks_per_func": round(sum(n["n_blocks"] for n in nodes.values()) / max(len(nodes), 1), 2),
        "max_in_degree": max((n["in_degree"] for n in nodes.values()), default=0),
        "max_out_degree": max((n["out_degree"] for n in nodes.values()), default=0),
        "n_weakly_connected": nx.number_weakly_connected_components(g),
    }
    with open(os.path.join(out_dir, f"{base}_stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, indent=2, ensure_ascii=False)
    print("[+] Thống kê:", json.dumps(stats, ensure_ascii=False))

    if args.draw:
        png = os.path.join(out_dir, f"{base}_fcg.png")
        draw_fcg(nodes, edges, png,
                 f"FCG - {base} ({stats['n_functions']} hàm, {stats['n_edges']} cạnh)")
        print("[+] Ảnh FCG:", png)

    print("[+] Danh sách nút:", nodes_csv)
    print("[+] Danh sách cạnh:", edges_csv)


if __name__ == "__main__":
    main()
