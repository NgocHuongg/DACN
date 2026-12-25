"""Biến bảng lời gọi hàm thành tensor theo cùng một quy trình khi train và quét."""

import csv
import hashlib

import torch
from torch_geometric.data import Data


BASE = ("size_bytes", "n_blocks", "n_callsites", "n_api_calls",
            "in_degree", "out_degree", "is_plt")


import re, json
from pathlib import Path
from functools import lru_cache
VOCAB = json.loads(Path(__file__).with_name("api.json").read_text(encoding="utf8"))
INDEX = {k:i+2 for i,k in enumerate(VOCAB)}
FEATURES = BASE + ("is_sim", "unknown_api","unresolved") + tuple(VOCAB)

@lru_cache(maxsize=50000)
def api_vector(names):
    vec = [0.] * (len(VOCAB)+2)
    for name in names.split(";"):
        if name:
            vec[1 if name.startswith("Unresolvable") else INDEX.get(re.sub("[AW]$", "",name),0)] = 1.
    return vec

def read_fcg(nodes_path, edges_path):
    with open(nodes_path, encoding="utf-8", newline="") as stream:
        nodes = list(csv.DictReader(stream))
    indices = {node["addr"]: i for i, node in enumerate(nodes)}
    with open(edges_path, encoding="utf-8", newline="") as stream:
        edges = sorted({
            (indices[edge["caller"]], indices[edge["callee"]])
            for edge in csv.DictReader(stream)
            if edge["caller"] in indices and edge["callee"] in indices
        })
    if not edges:
        raise ValueError("FCG không có cạnh lời gọi hợp lệ")
    return nodes, edges


def to_graph(nodes, edges, max_nodes):
    if len(nodes) > max_nodes:
        # Giữ các hàm nhiều lời gọi nhất và ít nhất một cạnh thực.
        ordered = sorted(range(len(nodes)), key=lambda i: (
            -(int(nodes[i]["in_degree"]) + int(nodes[i]["out_degree"])),
            -int(nodes[i]["n_blocks"]), i,
        ))
        selected = set(ordered[:max_nodes])
        if not any(a in selected and b in selected for a, b in edges):
            selected = set(ordered[:max_nodes - 2]).union(edges[0])
        mapping = {original: i for i, original in enumerate(sorted(selected))}
        nodes = [nodes[i] for i in mapping]
        edges = [(mapping[a], mapping[b]) for a, b in edges if a in mapping and b in mapping]

    features = torch.tensor([[float(node[key]) for key in BASE] + [float(node["is_sim"])] + api_vector(node["api_names"]) for node in nodes],
                            dtype=torch.float32)
    if not torch.isfinite(features).all() or (features < 0).any():
        raise ValueError("Đặc trưng FCG phải là số hữu hạn và không âm")
    edge_index = torch.tensor(edges, dtype=torch.long).t().contiguous()
    return Data(x=features.log1p(), edge_index=edge_index)


def normalize(graph, mean, std):
    graph.x = ((graph.x - mean) / std).clamp(-6.0, 6.0)


def graph_fingerprint(graph):
    digest = hashlib.sha256()
    digest.update(graph.x.numpy().tobytes())
    digest.update(graph.edge_index.numpy().tobytes())
    return digest.hexdigest()


