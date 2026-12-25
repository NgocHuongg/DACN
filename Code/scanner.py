import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path, PurePosixPath

HERE = os.path.dirname(os.path.abspath(__file__))
EXTRACT = os.path.join(HERE, "extract_fcg.py")
DYNAMIC = os.path.join(HERE, "dynamic_extract.py")
WEIGHTS = os.path.join(HERE, "model.pt")
PROCESS_FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0

import networkx as nx
import torch
import torch.nn.functional as F
from torch.nn import Linear
from torch_geometric.data import Batch
from torch_geometric.nn import GATv2Conv, SAGEConv, global_max_pool, global_mean_pool

from graph_features import FEATURES, graph_fingerprint, normalize, read_fcg, to_graph
from pe_metadata import read_pe_metadata


class SAGEGATv2(torch.nn.Module):
    """Cùng kiến trúc với mô hình huấn luyện trong đồ án."""

    def __init__(self, in_dim, hid, n_class, heads=2):
        super().__init__()
        self.sage1 = SAGEConv(in_dim - 9, hid)
        self.sage2 = SAGEConv(hid, hid)
        self.gat = GATv2Conv(hid, hid, heads=heads, concat=True)
        self.lin = Linear(hid * heads * 2, n_class)

    def forward(self, data):
        x, ei, batch = data.x, data.edge_index, data.batch
        x = F.relu(self.sage1(F.dropout(x[:, 9:], p=0.25, training=self.training), ei.flip(0)))
        x = F.relu(self.sage2(x, ei))
        x = F.elu(self.gat(x, ei))
        active = (data.x[:, 9:] > 0).any(dim=1)
        count = global_mean_pool(active.float().unsqueeze(1), batch)
        keep = active | (count[batch, 0] == 0)
        g = torch.cat([global_mean_pool(x[keep], batch[keep]), global_max_pool(x[keep], batch[keep])], dim=1)
        return self.lin(F.dropout(g, p=0.2, training=self.training))


def tao_do_thi_xem_truoc(nodes, pairs, gioi_han=18):
    """Lấy một cụm kết nối quanh hàm có nhiều hàng xóm nhất trong FCG."""
    do_thi = nx.DiGraph(pairs)
    hang_xom = do_thi.to_undirected()
    tam = max(hang_xom, key=lambda i: (hang_xom.degree(i), -i))
    chon = {tam: None}
    for _, i in nx.bfs_edges(
        hang_xom, tam, sort_neighbors=lambda ids: sorted(
            ids, key=lambda j: (-hang_xom.degree(j), j)
        )
    ):
        if len(chon) >= gioi_han:
            break
        chon[i] = None
    trich_doan = do_thi.subgraph(chon)
    toa_do = nx.spring_layout(trich_doan.to_undirected(), seed=42, iterations=80)
    return {
        "tam": tam,
        "nut": [
            {
                "id": i,
                "ten": nodes[i]["name"],
                "dia_chi": nodes[i]["addr"],
                "bac_vao": int(nodes[i]["in_degree"]),
                "bac_ra": int(nodes[i]["out_degree"]),
                "toa_do": [float(v) for v in toa_do[i]],
            }
            for i in chon
        ],
        "canh": list(trich_doan.edges),
    }


class MayQuet:
    """Bộ máy quét: trích FCG tĩnh -> đồ thị -> mô hình GNN -> kết luận."""

    def __init__(self):
        checkpoint = torch.load(WEIGHTS, map_location="cpu", weights_only=True)
        import hashlib
        cal = json.loads((Path(HERE)/"results/calibration.json").read_text(encoding="utf8"))
        if cal["model"] != hashlib.sha256(Path(WEIGHTS).read_bytes()).hexdigest():
            raise ValueError("Checkpoint đã đổi, cần chạy calibrate.py lại.")
        self.threshold = float(cal["threshold"])
        if not 0 < self.threshold < 1:
            raise ValueError("Ngưỡng validation không hợp lệ")
        self.mean = checkpoint["mean"]
        self.std = checkpoint["std"]
        self.max_nodes = checkpoint["max_nodes"]
        hidden = checkpoint["hidden"]
        self.model = SAGEGATv2(in_dim=len(FEATURES), hid=hidden, n_class=2)
        self.model.load_state_dict(checkpoint["state_dict"])
        self.model.eval()
        heads, channels = self.model.gat.heads, self.model.gat.out_channels
        self.thong_tin_mo_hinh = {
            "ten": "GraphSAGE + GATv2",
            "checkpoint": os.path.basename(WEIGHTS),
            "kien_truc": f"2 lớp GraphSAGE ({hidden} chiều) → GATv2 (2 đầu) → "
                        "mean/max pooling trên hàm gọi API (toàn FCG nếu thiếu API) → Linear (2 lớp đầu ra)",
            "tham_so": sum(p.numel() for p in self.model.parameters()),
            "dac_trung": FEATURES[9:],
            "do_thi_chuan_hoa": checkpoint["n_train"],
            "gioi_han_nut": self.max_nodes,
            "nguong": self.threshold,
            "luong": [
                ("GraphSAGE 1", f"{self.model.sage1.out_channels} chiều / hàm"),
                ("GraphSAGE 2", f"{self.model.sage2.out_channels} chiều / hàm"),
                ("GATv2", f"{heads} đầu × {channels} chiều"),
                ("Mean + Max", f"{self.model.lin.in_features} chiều / đồ thị"),
                ("Linear", f"{self.model.lin.out_features} điểm lớp"),
            ],
        }

    def trich_do_thi(self, pe_path, workdir):
        """Chạy trích xuất FCG tĩnh (không bao giờ thực thi tệp mẫu)."""
        r = subprocess.run(
            [sys.executable, EXTRACT, pe_path, "--out", workdir],
            capture_output=True, encoding="utf-8", errors="replace", timeout=600,
            creationflags=PROCESS_FLAGS, env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        name = os.path.splitext(os.path.basename(pe_path))[0]
        nodes_csv = os.path.join(workdir, f"{name}_nodes.csv")
        edges_csv = os.path.join(workdir, f"{name}_edges.csv")
        if r.returncode or not all(os.path.isfile(p) for p in (nodes_csv, edges_csv)):
            loi = (r.stderr or r.stdout or "").strip().splitlines()
            ly_do = loi[-1] if loi else "khong co loi ra"
            raise RuntimeError(f"Không trích được đồ thị lời gọi hàm ({ly_do})")
        return nodes_csv, edges_csv

    def du_doan(self, nodes_csv, edges_csv):
        nd, pairs = read_fcg(nodes_csv, edges_csv)
        g = to_graph(nd, pairs, self.max_nodes)
        signature = graph_fingerprint(g)
        normalize(g, self.mean, self.std)
        with torch.no_grad():
            prob = F.softmax(self.model(Batch.from_data_list([g])), dim=1)[0]
        p_doc = float(prob[1])
        return {
            "doc": p_doc > self.threshold,
            "do_tin_cay": max(p_doc, 1 - p_doc),
            "p_malicious": p_doc,
            "so_ham": len(nd),
            "so_canh": len(pairs),
            "so_ham_gnn": g.num_nodes,
            "fcg_fingerprint": signature,
            "do_thi": tao_do_thi_xem_truoc(nd, pairs),
        }

    def phan_tich_dong(self, pe_path):
        """Chay mau trong Windows Sandbox (moi truong cach ly, dung mot lan)
        va tra ve tom tat hanh vi. Chi chay khi nguoi dung bat tuy chon."""
        with tempfile.TemporaryDirectory() as out_dir:
            r = subprocess.run(
                [sys.executable, DYNAMIC, pe_path, "--mode", "sandbox",
                 "--timeout", "30", "--out", out_dir],
                capture_output=True, encoding="utf-8", errors="replace", timeout=420,
                creationflags=PROCESS_FLAGS, env={**os.environ, "PYTHONIOENCODING": "utf-8"})
            name = os.path.splitext(os.path.basename(pe_path))[0]
            bjson = os.path.join(out_dir, f"{name}_behavior.json")
            if r.returncode or not os.path.isfile(bjson):
                loi = (r.stderr or r.stdout or "").strip().splitlines()
                return {"loi": loi[-1] if loi else "Không có kết quả hành vi"}
            with open(bjson, encoding="utf-8") as f:
                b = json.load(f)
        n_con = len(b.get("child_processes", []))
        n_mang = len(b.get("network_connections", []))
        n_tep = sum(len(v) for v in b.get("files_created", {}).values())
        b["tom_tat"] = (f"PID gốc {b.get('root_pid', '?')} • {n_con} tiến trình con • {n_mang} đầu kết nối TCP • "
                        f"{n_tep} mục mới trong thư mục theo dõi • khoá khởi động: "
                        f"{'CÓ ĐỔI' if b.get('registry_autorun_changed') else 'không đổi'} • "
                        f"mẫu chạy {b.get('runtime_sec')} giây")
        if b.get("timed_out"):
            b["tom_tat"] += " • Đã hết thời gian quan sát"
        if b.get("exit_code") is not None:
            b["tom_tat"] += f"\nMã thoát: {b['exit_code']}"
        if not b.get("samples"):
            b["tom_tat"] += "\nTiến trình kết thúc trước lần lấy mẫu đầu tiên. Chưa đủ dữ liệu tiến trình và TCP."
        for warning in b.get("warnings", []):
            b["tom_tat"] += f"\nCảnh báo: {warning}"
        for child in b.get("child_processes", [])[:30]:
            b["tom_tat"] += f"\nCon: {child['name']} (PID {child['pid']}, cha {child['parent']})"
        for conn in b.get("network_connections", [])[:30]:
            b["tom_tat"] += (f"\nTCP · {conn['name']} (PID {conn['pid']}) · {conn['state']}"
                             f"\n  Nội bộ {conn['local']} ↔ Đối tác {conn['remote']}")
        if n_con > 30 or n_mang > 30:
            b["tom_tat"] += "\nChỉ hiện tối đa 30 mục mỗi nhóm."
        for key, title in (("stdout", "Đầu ra"), ("stderr", "Đầu ra lỗi")):
            value = b.get(key)
            if isinstance(value, str) and value.strip():
                b["tom_tat"] += f"\n{title}: {value[:4096].strip()}"
        b["nghi_ngo"] = bool(n_mang or b.get("registry_autorun_changed") or n_con)
        return b

    def quet_tep(self, pe_path, *, trong_kali=False):
        t0 = time.perf_counter()
        if not trong_kali:
            pe_path = os.path.abspath(pe_path)
        with tempfile.TemporaryDirectory(dir=HERE if trong_kali else None) as tmp:
            if trong_kali:
                metadata, nodes_csv, edges_csv = self.trich_do_thi_kali(pe_path, Path(tmp))
            else:
                metadata = read_pe_metadata(pe_path)
                nodes_csv, edges_csv = self.trich_do_thi(pe_path, tmp)
            kq = self.du_doan(nodes_csv, edges_csv)
        kq.update(metadata)
        kq["tep"] = os.path.basename(pe_path)
        kq["duong_dan"] = pe_path
        kq["mo_hinh"] = self.thong_tin_mo_hinh
        kq["thoi_gian_giay"] = round(time.perf_counter() - t0, 2)
        return kq

    def trich_do_thi_kali(self, pe_path, workdir):
        backup = Path(HERE)
        drive = backup.drive.rstrip(":").lower()
        backup_linux = PurePosixPath("/mnt", drive, *backup.parts[1:])
        out_linux = backup_linux / workdir.name
        cmd = [
            "wsl.exe", "-d", "kali-linux", "--exec",
            "/home/SeverusSnape/dacn/venv/bin/python", "-B",
            str(backup_linux / "lab_extract.py"), pe_path, str(out_linux),
        ]
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace",
                              timeout=600, creationflags=PROCESS_FLAGS)
        if proc.returncode:
            detail = (proc.stderr or proc.stdout).strip().splitlines()
            raise RuntimeError(detail[-1] if detail else "Không trích được FCG trong Kali")
        name = PurePosixPath(pe_path).stem
        metadata = json.loads((workdir / "pe_metadata.json").read_text(encoding="utf-8"))
        return metadata, workdir / f"{name}_nodes.csv", workdir / f"{name}_edges.csv"








