"""FCG Shield — giao diện quét tệp PE và đọc kết quả phân tích."""

import csv
import json
import os
import queue
import sys
import threading
import tkinter as tk
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from truc_quan import (
    ACCENT, AMBER, BG, FONT, LINE, MUTED, PANEL, RED, TEXT, dinh_dang_diem, mo_truc_quan,
)

PE_SUFFIXES = {".exe", ".dll", ".sys"}
HEADERS = ("tep", "ket_luan", "diem_doc", "so_ham", "so_canh", "thoi_gian")


@dataclass(frozen=True)
class YeuCau:
    path: Path
    thu_muc: bool
    sandbox: bool
    lab_path: str | None = None


def nhan_ket_qua(kq):
    if kq.get("loi"):
        return "LỖI", "loi"
    if kq["doc"]:
        return "XẾP ĐỘC", "doc"
    return "XẾP LÀNH", "sach"


class GiaoDien:
    def __init__(self, cua_so, tao_may_quet, mau_demo=()):
        self.cua_so = cua_so
        self.tao_may_quet = tao_may_quet
        self.mau_demo = tuple(mau_demo)
        self.may_quet = None
        self.kenh = queue.Queue()
        self.cho = deque()
        self.dung = threading.Event()
        self.dang_quet = False
        self.dong_sau_quet = False
        self.ket_qua = {}
        self.cua_so_mau = {}
        self.sandbox = tk.BooleanVar(master=cua_so, value=False)
        self.trang_thai = tk.StringVar(master=cua_so, value="Sẵn sàng quét")
        self.hang_doi = tk.StringVar(master=cua_so)
        cua_so.title("FCG Shield")
        cua_so.geometry("1130x680")
        cua_so.minsize(870, 520)
        cua_so.configure(bg=BG)
        self.tao_giao_dien()
        cua_so.protocol("WM_DELETE_WINDOW", self.dong_cua_so)
        cua_so.after(80, self.nhan_su_kien)

    def tao_giao_dien(self):
        style = ttk.Style(self.cua_so)
        style.theme_use("clam")
        style.configure(".", font=(FONT, 10))
        style.configure("Action.TButton", padding=(12, 7), background=PANEL,
                        foreground=TEXT, bordercolor=LINE, lightcolor=PANEL, darkcolor=PANEL)
        style.map("Action.TButton", background=[("active", LINE)],
                  foreground=[("disabled", "#748496")])
        style.configure("Primary.TButton", padding=(12, 7), background=ACCENT,
                        foreground=BG, font=(FONT, 10, "bold"))
        style.map("Primary.TButton", background=[("active", "#A5F3EB")])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=TEXT, rowheight=34, borderwidth=0)
        style.configure("Treeview.Heading", background=LINE, foreground=TEXT,
                        padding=(5, 8), relief="flat", font=(FONT, 10, "bold"))
        style.map("Treeview", background=[("selected", "#355169")])
        style.configure("Horizontal.TProgressbar", troughcolor=LINE, background=ACCENT,
                        bordercolor=LINE, lightcolor=ACCENT, darkcolor=ACCENT)
        style.configure("TPanedwindow", background=BG)

        dau = tk.Frame(self.cua_so, bg=BG)
        dau.pack(fill="x", padx=22, pady=(16, 13))
        tk.Label(dau, text="FCG Shield", bg=BG, fg=TEXT,
                 font=(FONT, 25, "bold"), anchor="w").pack(fill="x")
        tk.Label(dau, text="GraphSAGE + GATv2  ·  Ưu tiên phát hiện  ·  Ngưỡng theo validation Dike", bg=BG, fg=MUTED,
                 font=(FONT, 10), anchor="w").pack(fill="x")

        nut = tk.Frame(self.cua_so, bg=BG)
        nut.pack(fill="x", padx=22)
        ttk.Button(nut, text="Chọn tệp", command=self.chon_tep,
                   style="Primary.TButton").pack(side="left", padx=(0, 8))
        ttk.Button(nut, text="Quét thư mục", command=self.chon_thu_muc,
                   style="Action.TButton").pack(side="left", padx=(0, 8))
        self.nut_dung = ttk.Button(nut, text="Dừng sau mẫu hiện tại", command=self.dung_quet,
                                   style="Action.TButton", state="disabled")
        self.nut_dung.pack(side="left", padx=(0, 8))
        self.nut_xuat = ttk.Button(nut, text="Xuất CSV", command=self.xuat_nhat_ky,
                                   style="Action.TButton", state="disabled")
        self.nut_xuat.pack(side="left")
        if self.mau_demo:
            ttk.Button(nut, text="Quét mẫu demo", command=self.quet_demo,
                       style="Primary.TButton").pack(side="left", padx=(8, 0))
        else:
            tk.Checkbutton(nut, text="Phân tích động trong Sandbox", variable=self.sandbox,
                           bg=BG, fg=MUTED, activebackground=BG, activeforeground=TEXT,
                           selectcolor=PANEL, highlightthickness=0).pack(side="right")

        tien_trinh = tk.Frame(self.cua_so, bg=BG)
        tien_trinh.pack(fill="x", padx=22, pady=(15, 13))
        tk.Label(tien_trinh, textvariable=self.trang_thai, bg=BG, fg=TEXT,
                 anchor="w").pack(side="top", fill="x")
        self.thanh = ttk.Progressbar(tien_trinh, mode="determinate", maximum=1)
        self.thanh.pack(fill="x", pady=(5, 3))
        tk.Label(tien_trinh, textvariable=self.hang_doi, bg=BG, fg=MUTED,
                 anchor="w").pack(fill="x")

        noi_dung = ttk.Panedwindow(self.cua_so, orient="horizontal")
        noi_dung.pack(fill="both", expand=True, padx=22, pady=(0, 18))
        trai = tk.Frame(noi_dung, bg=PANEL, width=600)
        phai = tk.Frame(noi_dung, bg=PANEL, width=400)
        noi_dung.add(trai, weight=3)
        noi_dung.add(phai, weight=2)
        for khung, tieu_de in ((trai, "Nhật ký quét"), (phai, "Chi tiết mẫu")):
            tk.Label(khung, text=tieu_de, bg=PANEL, fg=TEXT, anchor="w",
                     font=(FONT, 12, "bold")).pack(fill="x", padx=12, pady=10)
        tk.Label(trai, text="Nhấp đúp vào một mẫu để xem đồ thị", bg=PANEL, fg=MUTED,
                 anchor="w", font=(FONT, 9)).pack(fill="x", padx=12, pady=(0, 7))

        bang_khung = tk.Frame(trai, bg=PANEL)
        bang_khung.pack(fill="both", expand=True)
        self.bang = ttk.Treeview(bang_khung, columns=HEADERS, show="headings", selectmode="browse")
        thanh_bang = ttk.Scrollbar(bang_khung, orient="vertical", command=self.bang.yview)
        self.bang.configure(yscrollcommand=thanh_bang.set)
        self.bang.pack(side="left", fill="both", expand=True)
        thanh_bang.pack(side="right", fill="y")
        for key, label, width in zip(
            HEADERS, ("Tệp", "Nhãn GNN", "Điểm độc", "Hàm", "Cạnh", "Giây"),
            (210, 110, 70, 58, 58, 53),
        ):
            self.bang.heading(key, text=label, anchor="w" if key == "tep" else "center")
            self.bang.column(key, width=width, minwidth=width if key != "tep" else 90,
                             stretch=key == "tep", anchor="w" if key == "tep" else "center")
        for nhan, mau in (("doc", RED), ("sach", TEXT), ("loi", AMBER)):
            self.bang.tag_configure(nhan, foreground=mau)
        self.bang.bind("<<TreeviewSelect>>", self.hien_chi_tiet)
        self.bang.bind("<Double-Button-1>", self.mo_do_thi)
        self.bang.bind("<Return>", self.mo_do_thi)

        chi_tiet = tk.Frame(phai, bg=PANEL)
        chi_tiet.pack(fill="both", expand=True, padx=(12, 4), pady=(0, 10))
        self.van_ban = tk.Text(chi_tiet, wrap="word", bd=0, highlightthickness=0,
                             background=PANEL, foreground=TEXT, selectbackground=LINE,
                             selectforeground=TEXT, font=(FONT, 10), width=36,
                             padx=2, pady=5, spacing3=3)
        thanh_chi_tiet = ttk.Scrollbar(chi_tiet, orient="vertical", command=self.van_ban.yview)
        self.van_ban.configure(yscrollcommand=thanh_chi_tiet.set)
        self.van_ban.pack(side="left", fill="both", expand=True)
        thanh_chi_tiet.pack(side="right", fill="y")
        self.van_ban.tag_configure("title", font=(FONT, 12, "bold"))
        self.van_ban.tag_configure("section", foreground=ACCENT, font=(FONT, 10, "bold"))
        for nhan, mau in (("doc", RED), ("sach", TEXT), ("loi", AMBER)):
            self.van_ban.tag_configure(nhan, foreground=mau, font=(FONT, 10, "bold"))
        self.hien_chi_tiet()

    def chon_tep(self):
        if self.dong_sau_quet:
            return
        paths = filedialog.askopenfilenames(
            parent=self.cua_so, title="Chọn tệp PE để quét",
            filetypes=[("Tệp Windows PE", "*.exe *.dll *.sys"), ("Tất cả tệp", "*.*")])
        self.them_yeu_cau(paths, thu_muc=False)

    def chon_thu_muc(self):
        if self.dong_sau_quet:
            return
        path = filedialog.askdirectory(parent=self.cua_so, title="Chọn thư mục chứa tệp PE")
        if path:
            self.them_yeu_cau([path], thu_muc=True)

    def them_yeu_cau(self, paths, thu_muc):
        sandbox = self.sandbox.get()
        self.cho.extend(YeuCau(Path(path), thu_muc, sandbox) for path in paths)
        self.bat_dau_luot()

    def quet_demo(self):
        if self.dang_quet:
            return
        self.cho.extend(self.mau_demo)
        self.bat_dau_luot()

    def bat_dau_luot(self):
        if not self.dang_quet and self.cho:
            yeu_cau = self.cho.popleft()
            self.dung.clear()
            self.dang_quet = True
            self.trang_thai.set(f"Chuẩn bị quét {yeu_cau.path.name}…")
            self.thanh.configure(value=0, maximum=1)
            self.nut_dung.configure(state="normal")
            threading.Thread(target=self.quet_nen, args=(yeu_cau,), daemon=True).start()
        self.cap_nhat_hang_doi()

    def cap_nhat_hang_doi(self):
        self.hang_doi.set(f"{len(self.cho)} lượt đang chờ" if self.cho else "")

    def quet_nen(self, yeu_cau):
        so_da_quet = 0
        try:
            files = [yeu_cau.path]
            if yeu_cau.thu_muc:
                files = sorted(p for p in yeu_cau.path.iterdir()
                               if p.suffix.lower() in PE_SUFFIXES and p.is_file())
            if not files:
                self.kenh.put(("ket_thuc", "Thư mục không có tệp .exe, .dll hoặc .sys"))
                return
            self.kenh.put(("bat_dau", len(files)))
            if self.may_quet is None and not self.dung.is_set():
                self.kenh.put(("trang_thai", "Đang nạp mô hình GraphSAGE + GATv2…"))
                self.may_quet = self.tao_may_quet()
            for i, path in enumerate(files, 1):
                if self.dung.is_set():
                    break
                self.kenh.put(("trang_thai", f"Đang quét {i}/{len(files)} · {path.name}"))
                try:
                    kq = self.may_quet.quet_tep(
                        yeu_cau.lab_path or str(path), trong_kali=yeu_cau.lab_path is not None,
                    )
                except Exception as exc:
                    kq = {"tep": path.name, "duong_dan": str(path), "loi": str(exc) or type(exc).__name__}
                if yeu_cau.sandbox and not kq.get("loi") and not self.dung.is_set():
                    self.kenh.put(("trang_thai", f"Windows Sandbox · {path.name}"))
                    try:
                        kq["hanh_vi"] = self.may_quet.phan_tich_dong(str(path))
                    except Exception as exc:
                        kq["hanh_vi"] = {"loi": str(exc) or type(exc).__name__}
                self.kenh.put(("ket_qua", i, kq))
                so_da_quet = i
            trang_thai = "Đã dừng" if self.dung.is_set() else "Hoàn tất"
            self.kenh.put(("ket_thuc", f"{trang_thai} · {so_da_quet}/{len(files)} tệp"))
        except Exception as exc:
            self.kenh.put(("ket_thuc", f"Không bắt đầu được lượt quét · {exc}"))

    def nhan_su_kien(self):
        for _ in range(40):
            try:
                loai, *du_lieu = self.kenh.get_nowait()
            except queue.Empty:
                break
            if loai == "bat_dau":
                self.thanh.configure(maximum=du_lieu[0])
            elif loai == "trang_thai" and not self.dung.is_set():
                self.trang_thai.set(du_lieu[0])
            elif loai == "ket_qua":
                i, kq = du_lieu
                self.thanh.configure(value=i)
                self.them_ket_qua(kq)
            elif loai == "ket_thuc":
                if self.dong_sau_quet:
                    self.cua_so.destroy()
                    return
                self.dang_quet = False
                self.nut_dung.configure(state="disabled")
                self.trang_thai.set(du_lieu[0])
                self.bat_dau_luot()
        self.cua_so.after(80, self.nhan_su_kien)

    def dung_quet(self):
        self.cho.clear()
        self.dung.set()
        self.nut_dung.configure(state="disabled")
        self.trang_thai.set("Đang dừng sau mẫu hiện tại…")
        self.cap_nhat_hang_doi()

    def dong_cua_so(self):
        if self.dang_quet:
            self.dong_sau_quet = True
            self.dung_quet()
            self.trang_thai.set("Đang chờ mẫu hiện tại hoàn tất để đóng cửa sổ…")
            return
        self.cua_so.destroy()

    def them_ket_qua(self, kq):
        ket_luan, tag = nhan_ket_qua(kq)
        diem = dinh_dang_diem(kq["p_malicious"]) if not kq.get("loi") else ""
        dong = self.bang.insert("", "end", values=(
            kq["tep"], ket_luan, diem, kq.get("so_ham", ""), kq.get("so_canh", ""),
            kq.get("thoi_gian_giay", "")), tags=(tag,))
        self.ket_qua[dong] = kq
        self.nut_xuat.configure(state="normal")
        if not self.bang.selection():
            self.bang.selection_set(dong)
            self.bang.focus(dong)

    def mo_do_thi(self, event):
        if event.keysym == "Return":
            dong = self.bang.focus()
        else:
            dong = self.bang.identify_row(event.y)
        if dong not in self.ket_qua:
            return
        window = self.cua_so_mau.get(dong)
        if window is None:
            window = mo_truc_quan(self.cua_so, self.ket_qua[dong])
            self.cua_so_mau[dong] = window

            def quen_cua_so(ev):
                if ev.widget == window:
                    self.cua_so_mau.pop(dong, None)

            window.bind("<Destroy>", quen_cua_so, add="+")
        window.deiconify()
        window.lift()
        window.focus_set()

    def hien_chi_tiet(self, _event=None):
        selected = self.bang.selection()
        kq = self.ket_qua.get(selected[0]) if selected else None
        self.van_ban.configure(state="normal")
        self.van_ban.delete("1.0", "end")
        if kq is None:
            self.van_ban.insert("end", "Chọn một tệp trong nhật ký để xem kết quả phân tích.")
        else:
            self.viet_chi_tiet(kq)
        self.van_ban.configure(state="disabled")
        self.van_ban.yview_moveto(0)

    def viet_chi_tiet(self, kq):
        viet = self.van_ban.insert
        ket_luan, tag = nhan_ket_qua(kq)
        viet("end", f"{kq['tep']}\n", "title")
        viet("end", f"{ket_luan}\n", tag)
        viet("end", f"{kq['duong_dan']}\n")
        if kq.get("loi"):
            if kq.get("sha256"):
                viet("end", f"\nSHA-256\n{kq['sha256']}\n")
            viet("end", f"\nLỗi quét tĩnh: {kq['loi']}\n")
            return
        p_doc = kq["p_malicious"]
        viet("end", "\nĐiểm softmax · ưu tiên phát hiện\n", "section")
        viet("end", f"Lành {dinh_dang_diem(1 - p_doc)}   ·   Độc {dinh_dang_diem(p_doc)}\n")
        viet("end", "\nĐồ thị lời gọi hàm\n", "section")
        viet("end", f"{kq['kich_thuoc']:,} byte · {kq['thoi_gian_giay']} giây quét tĩnh\n")
        viet("end", f"{kq['so_ham']:,} hàm · {kq['so_canh']:,} cạnh lời gọi\n"
                    f"SHA-256\n{kq['sha256']}\n")
        if kq["so_ham_gnn"] != kq["so_ham"]:
            viet("end", f"GNN dùng {kq['so_ham_gnn']:,} nút sau lấy mẫu để suy luận.\n")
        mo_hinh = kq["mo_hinh"]
        viet("end", "\nMô hình mạng nơ-ron\n", "section")
        viet("end", f"{mo_hinh['ten']} · {mo_hinh['tham_so']:,} tham số\n"
                    f"{mo_hinh['kien_truc']}\n"
                    f"Checkpoint {mo_hinh['checkpoint']}\n"
                    f"Ngưỡng độc > {mo_hinh['nguong']:.4%} (validation Dike, ưu tiên phát hiện)\n"
                    f"Đặc trưng nút: 128 API từ tập train\n")
        hanh_vi = kq.get("hanh_vi")
        if hanh_vi:
            viet("end", "\nWindows Sandbox\n", "section")
            if not hanh_vi.get("loi"):
                viet("end", "Mạng ngoài bị tắt. TCP nội bộ trong Sandbox vẫn hoạt động.\n")
            viet("end", hanh_vi.get("loi") or hanh_vi["tom_tat"])

    def xuat_nhat_ky(self):
        path = filedialog.asksaveasfilename(
            parent=self.cua_so, title="Xuất nhật ký", defaultextension=".csv",
            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f)
                writer.writerow((*HEADERS, "duong_dan", "sha256", "p_malicious", "mo_hinh", "loi"))
                for dong in self.bang.get_children():
                    kq = self.ket_qua[dong]
                    writer.writerow((*self.bang.item(dong, "values"), kq["duong_dan"],
                                     kq.get("sha256", ""), kq.get("p_malicious", ""),
                                     kq.get("mo_hinh", {}).get("ten", ""), kq.get("loi", "")))
        except OSError as exc:
            messagebox.showerror("Không xuất được CSV", str(exc), parent=self.cua_so)


def tao_may_quet():
    from scanner import MayQuet
    return MayQuet()


def selftest(paths):
    may_quet = tao_may_quet()
    failed = False
    for path in paths:
        try:
            kq = may_quet.quet_tep(path)
            kq.pop("do_thi", None)
            kq["ket_luan"], _ = nhan_ket_qua(kq)
            failed |= bool(kq.get("loi"))
            print(json.dumps(kq, ensure_ascii=False))
        except Exception as exc:
            failed = True
            print(json.dumps({"tep": os.path.basename(path), "loi": str(exc)}, ensure_ascii=False))
    return int(failed)


def main():
    if "--selftest" in sys.argv:
        return selftest([arg for arg in sys.argv[1:] if arg != "--selftest"])
    root = tk.Tk()
    mau_demo = ()
    mode = sys.argv[1] if len(sys.argv) > 1 else None
    if mode in {"--demo", "--demo-malwarebazaar", "--presentation"}:
        results = Path(__file__).resolve().parent / "results"
        try:
            if mode == "--presentation":
                paths = json.loads((results / "presentation.json").read_text(encoding="utf8"))
                if not paths or len(set(paths)) != len(paths):
                    raise ValueError("Danh sách PE trống hoặc bị lặp.")
            elif mode == "--demo":
                rows = json.loads((results / "demo_cases.json").read_text(encoding="utf-8"))
                if ([row["label"] for row in rows] != [0, 1]
                        or Path(rows[0]["path"]).name != "freebcp.exe"
                        or any(row["label"] != row["prediction"] for row in rows)):
                    raise ValueError("Cần freebcp.exe và một PE mã độc đã kiểm thử trong Kali.")
                paths = [row["path"] for row in rows]
            else:
                rows = json.loads(
                    (results / "malwarebazaar_cases.json").read_text(encoding="utf-8-sig")
                )
                paths = [row["lab_path"] for row in rows]
                if len(paths) != 4 or len(set(paths)) != 4:
                    raise ValueError("Cần đúng bốn mẫu PE riêng biệt đã chuẩn bị trong Kali.")
            if any(Path(path).suffix.lower() != ".exe" for path in paths):
                raise ValueError("Tất cả đầu vào demo phải là tệp .exe.")
            mau_demo = [YeuCau(Path(path), False, False, lab_path=path) for path in paths]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            root.withdraw()
            messagebox.showerror("Thiếu mẫu demo PE", str(exc), parent=root)
            root.destroy()
            return 1
    GiaoDien(root, tao_may_quet, mau_demo=mau_demo)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())




