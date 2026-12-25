"""Hiển thị đồ thị lời gọi hàm và luồng suy luận của một mẫu."""

import math
import tkinter as tk
from tkinter import ttk


BG = "#111923"
PANEL = "#192532"
LINE = "#2C3D4E"
TEXT = "#EDF3FA"
MUTED = "#AFBDCE"
ACCENT = "#81E0D8"
GREEN = "#8EE2AE"
RED = "#FFADB0"
AMBER = "#F9CE86"
FONT = "Segoe UI"
CALL_IN = "#A8B9F1"
CALL_OUT = ACCENT


def dinh_dang_diem(diem):
    if diem < 0.0001:
        return "<0.01%"
    if diem > 0.9999:
        return ">99.99%"
    return f"{diem:.2%}"


class DoThiLoiGoi:
    def __init__(self, frame, kq):
        graph = kq["do_thi"]
        self.nodes = {node["id"]: node for node in graph["nut"]}
        self.edges = set(map(tuple, graph["canh"]))
        self.labels = {node_id: i for i, node_id in enumerate(self.nodes, 1)}
        self.selected = graph["tam"]
        tk.Label(
            frame, bg=BG, fg=MUTED, anchor="w", font=(FONT, 10),
            text=f"Đang xem {len(self.nodes)}/{kq['so_ham']} hàm và "
                 f"{len(self.edges)}/{kq['so_canh']} cạnh. Chọn một nút để xem hàm.",
        ).pack(fill="x", padx=14, pady=(12, 8))
        self.canvas = tk.Canvas(frame, bg=PANEL, highlightthickness=1,
                                highlightbackground=LINE, width=1, height=1)
        self.canvas.pack(fill="both", expand=True, padx=14)
        self.status = tk.Label(frame, bg=BG, fg=TEXT, justify="left",
                               anchor="w", font=(FONT, 10))
        self.status.pack(fill="x", padx=14, pady=(9, 3))
        legend = tk.Frame(frame, bg=BG)
        legend.pack(fill="x", padx=14, pady=(0, 10))
        for label, color in (("Tím · lời gọi đến", CALL_IN), ("Xanh · lời gọi đi", CALL_OUT),
                             ("Mũi tên chỉ về hàm được gọi", MUTED)):
            tk.Label(legend, text=label, bg=BG, fg=color,
                     font=(FONT, 9)).pack(side="left", padx=(0, 14))
        self.canvas.bind("<Configure>", self.ve)

    def chon(self, node_id):
        self.selected = node_id
        self.ve()

    def ve(self, _event=None):
        canvas = self.canvas
        canvas.delete("all")
        width, height = canvas.winfo_width(), canvas.winfo_height()
        cx, cy = width / 2, height / 2
        points = {
            i: (cx + x * max(1, cx - 38), cy + y * max(1, cy - 38))
            for i, node in self.nodes.items() for x, y in [node["toa_do"]]
        }
        for i, j in sorted(self.edges, key=lambda edge: (self.selected in edge, edge)):
            self.ve_canh(i, j, points)

        for i, (x, y) in points.items():
            active = i == self.selected
            fill = ACCENT if active else "#28445A"
            tag = f"ham-{i}"
            canvas.create_oval(x - 13, y - 13, x + 13, y + 13, tags=tag,
                               fill=fill, outline=ACCENT if active else "#7490AA", width=2)
            canvas.create_text(x, y, text=self.labels[i], tags=tag,
                               fill=BG if active else TEXT, font=(FONT, 9, "bold"))
            canvas.tag_bind(tag, "<Button-1>", lambda _ev, node_id=i: self.chon(node_id))
            canvas.tag_bind(tag, "<Enter>", lambda _ev: canvas.configure(cursor="hand2"))
            canvas.tag_bind(tag, "<Leave>", lambda _ev: canvas.configure(cursor=""))

        node = self.nodes[self.selected]
        name = node["ten"]
        self.status.configure(
            wraplength=max(width - 14, 1),
            text=f"{self.labels[self.selected]}. {name}  ·  {node['dia_chi']}\n"
                 f"Trong FCG đầy đủ: {node['bac_vao']} lời gọi đến · {node['bac_ra']} lời gọi đi",
        )

    def ve_canh(self, i, j, points):
        x1, y1 = points[i]
        x2, y2 = points[j]
        color = CALL_OUT if i == self.selected else CALL_IN if j == self.selected else "#566D82"
        width = 2 if self.selected in (i, j) else 1
        if i == j:
            self.canvas.create_line(x1 - 8, y1 - 10, x1 - 25, y1 - 38, x1 + 25, y1 - 38,
                                    x1 + 8, y1 - 10, smooth=True, arrow="last",
                                    fill=color, width=width)
            return
        dist = math.hypot(x2 - x1, y2 - y1)
        if dist < 1:
            return
        dx, dy = (x2 - x1) / dist, (y2 - y1) / dist
        side = 4 if (j, i) in self.edges else 0
        self.canvas.create_line(
            x1 + dx * 13 - dy * side, y1 + dy * 13 + dx * side,
            x2 - dx * 14 - dy * side, y2 - dy * 14 + dx * side,
            arrow="last", arrowshape=(7, 9, 3), fill=color, width=width,
        )


def tao_so_do_mo_hinh(frame, kq):
    model = kq["mo_hinh"]
    tk.Label(frame, text=f"{model['ten']}  ·  {model['tham_so']:,} tham số",
             bg=BG, fg=TEXT, font=(FONT, 12, "bold"), anchor="w").pack(
                 fill="x", padx=16, pady=(16, 5))
    tk.Label(frame, text=f"Mô hình lấy đồ thị của {kq['tep']} làm đầu vào.",
             bg=BG, fg=MUTED, font=(FONT, 10), anchor="w").pack(fill="x", padx=16)
    plot = tk.Canvas(frame, bg=PANEL, highlightthickness=1, highlightbackground=LINE,
                     width=1, height=275)
    plot.pack(fill="x", padx=16, pady=14)
    steps = [("FCG đầu vào", f"{kq['so_ham']:,} hàm × {len(model['dac_trung'])} đặc trưng"),
             *model["luong"]]

    def ve(event):
        plot.delete("all")
        gap = 18
        width = (event.width - (len(steps) + 1) * gap) / len(steps)
        for i, (name, dim) in enumerate(steps):
            x = gap + i * (width + gap)
            if i:
                plot.create_line(x - gap + 2, 63, x - 2, 63, arrow="last", fill=ACCENT)
            plot.create_rectangle(x, 20, x + width, 106, fill=BG, outline=LINE)
            plot.create_text(x + width / 2, 42, text=name, fill=ACCENT,
                             font=(FONT, 10, "bold"), width=width - 5)
            plot.create_text(x + width / 2, 76, text=dim, fill=TEXT,
                             font=(FONT, 9), width=width - 10)
        plot.create_text(gap, 142, text="Điểm softmax của mô hình", anchor="w",
                         fill=TEXT, font=(FONT, 11, "bold"))
        left, right = gap + 115, event.width - gap
        p = kq["p_malicious"]
        for y, name, value, color in ((170, "Lành", 1 - p, GREEN), (216, "Độc", p, RED)):
            plot.create_text(gap, y + 7, text=f"{name}  {dinh_dang_diem(value)}",
                             anchor="w", fill=TEXT, font=(FONT, 10))
            plot.create_rectangle(left, y, right, y + 15, fill=LINE, width=0)
            if value > 0:
                plot.create_rectangle(left, y, left + (right - left) * value, y + 15,
                                      fill=color, width=0)
        threshold = model["nguong"]
        marker = left + (right-left) * threshold
        plot.create_line(marker, 210, marker, 237, fill=TEXT, width=2)
        plot.create_text(marker, 250, text=f"Ngưỡng độc {threshold:.4%}", fill=TEXT, font=(FONT, 9))

    plot.bind("<Configure>", ve)
    tk.Label(frame, text=f"Checkpoint: {model['checkpoint']}", bg=BG, fg=MUTED,
             font=(FONT, 10), anchor="w").pack(fill="x", padx=16)


def mo_truc_quan(parent, kq):
    window = tk.Toplevel(parent)
    window.title(f"Trực quan mẫu — {kq['tep']}")
    window.geometry("880x600")
    window.minsize(760, 455)
    window.configure(bg=BG)
    window.bind("<Escape>", lambda _event: window.destroy())
    tk.Label(window, text=kq["tep"], bg=BG, fg=TEXT, font=(FONT, 16, "bold"),
             anchor="w").pack(fill="x", padx=16, pady=(12, 7))
    if kq.get("loi") or not kq.get("do_thi"):
        tk.Label(window, text=f"Không có đồ thị cho mẫu này.\n{kq.get('loi', '')}",
                 bg=BG, fg=MUTED, font=(FONT, 10), anchor="w", justify="left",
                 wraplength=680).pack(fill="x", padx=16, pady=8)
        return window

    notebook = ttk.Notebook(window)
    notebook.pack(fill="both", expand=True, padx=14, pady=(0, 14))
    graph_frame = tk.Frame(notebook, bg=BG)
    model_frame = tk.Frame(notebook, bg=BG)
    notebook.add(graph_frame, text="Đồ thị lời gọi hàm")
    notebook.add(model_frame, text="Mạng nơ-ron")
    DoThiLoiGoi(graph_frame, kq)
    tao_so_do_mo_hinh(model_frame, kq)
    return window

