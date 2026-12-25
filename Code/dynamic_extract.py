# -*- coding: utf-8 -*-
"""
Trích xuất đặc trưng HÀNH VI (trích xuất động) cho tệp PE.

Hai chế độ:
  - local  : chạy tệp an toàn (kiểm thử/mẫu sạch) trong tiến trình con bị giới hạn
             thời gian, quan sát: thời gian chạy, tiến trình con, tệp sinh ra,
             thay đổi khoá registry khởi động, kết nối mạng của tiến trình.
  - sandbox: điều phối Windows Sandbox — sao chép mẫu vào thư mục chia sẻ,
             khởi động SANDBOX.wsb (môi trường Windows cách ly, dùng một lần),
             đọc kết quả hành vi từ thư mục đầu ra.

Kết quả: <tên>_behavior.json (chi tiết) và dòng đặc trưng CSV để gộp vào
pipeline phân loại.

Cách chạy:
  python dynamic_extract.py <tệp_PE> --mode local
  python dynamic_extract.py <tệp_PE> --mode sandbox
"""
import argparse
import csv
import json
import os
import shutil
import subprocess
import time
import tempfile
import xml.etree.ElementTree as ET
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
SANDBOX_DIR = os.path.join(HERE, "sandbox")
REG_RUN_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"


def snapshot_files(paths):
    """Chụp danh sách tệp trong các thư mục mục tiêu."""
    snap = {}
    for p in paths:
        try:
            snap[p] = set(os.listdir(p))
        except OSError:
            snap[p] = set()
    return snap


def snapshot_registry():
    """Đọc khoá registry khởi động của user (nơi mã độc hay cài persistence)."""
    r = subprocess.run(["reg", "query", REG_RUN_KEY], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""


def child_processes(pid):
    """Liệt kê tiến trình con của pid qua WMI (có sẵn trên Windows)."""
    cmd = (f'powershell -NoProfile -Command "Get-CimInstance Win32_Process '
           f'-Filter \'ParentProcessId={pid}\' | Select-Object -ExpandProperty Name"')
    r = subprocess.run(cmd, capture_output=True, text=True, shell=False)
    return [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]


def network_connections(pid):
    """Kết nối mạng đang mở của tiến trình (netstat có sẵn trên Windows)."""
    r = subprocess.run(["netstat", "-ano"], capture_output=True, text=True)
    conns = []
    for ln in r.stdout.splitlines():
        parts = ln.split()
        if len(parts) >= 5 and parts[-1] == str(pid) and parts[0] in ("TCP", "UDP"):
            conns.append({"proto": parts[0], "local": parts[1], "remote": parts[2]})
    return conns


def run_local(pe_path, timeout):
    """Chạy tệp trong chế độ an toàn cục bộ (chỉ dùng cho mẫu sạch/kiểm thử)."""
    watch_dirs = [os.environ.get("TEMP", r"C:\Windows\\Temp"),
                  os.path.dirname(os.path.abspath(pe_path))]
    before_files = snapshot_files(watch_dirs)
    before_reg = snapshot_registry()

    t0 = time.time()
    proc = subprocess.Popen([pe_path], shell=False,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    children, conns = [], []
    try:
        for _ in range(timeout * 2):
            if proc.poll() is not None:
                break
            time.sleep(0.5)
            children += child_processes(proc.pid)
            conns += network_connections(proc.pid)
        else:
            proc.kill()
    except Exception:
        pass
    runtime = time.time() - t0
    exit_code = proc.poll()

    after_files = snapshot_files(watch_dirs)
    after_reg = snapshot_registry()
    created = {p: sorted(after_files[p] - before_files[p]) for p in watch_dirs}
    created = {p: v for p, v in created.items() if v}

    behavior = {
        "pe_file": os.path.basename(pe_path), "mode": "local",
        "runtime_sec": round(runtime, 2), "exit_code": exit_code,
        "child_processes": sorted(set(children)),
        "network_connections": conns,
        "files_created": created,
        "registry_autorun_changed": before_reg != after_reg,
    }
    return behavior


def mo_cau_hinh_sandbox(wsb):
    """Mở .wsb bằng ứng dụng Windows đã đăng ký, hỗ trợ cả client từ Store."""
    try:
        os.startfile(wsb)
    except OSError as exc:
        if exc.winerror not in (2, 3, 1155):
            raise
        legacy = os.path.join(os.environ["SystemRoot"], "System32", "WindowsSandbox.exe")
        if os.path.isfile(legacy):
            subprocess.Popen([legacy, wsb])
            return
        raise RuntimeError(
            "Windows chưa có trình mở tệp .wsb. Bật Windows Sandbox trong Windows "
            "Features, khởi động lại nếu được yêu cầu, rồi mở Windows Sandbox "
            "từ Start một lần trước khi quét lại."
        ) from exc


@contextmanager
def thu_muc_phien_sandbox():
    """Cho Windows thời gian nhả khóa thư mục chia sẻ khi Sandbox kết thúc."""
    temp = tempfile.TemporaryDirectory(prefix="FCGShieldSandbox-", ignore_cleanup_errors=True)
    try:
        yield temp.name
    finally:
        for _ in range(20):
            temp.cleanup()
            if not os.path.exists(temp.name):
                break
            time.sleep(0.5)


BLOCKED_MESSAGE = (
    "Windows đã chặn tệp do phát hiện virus hoặc phần mềm có thể không mong muốn. "
    "Không có dữ liệu hành vi. Xem Lịch sử bảo vệ trong Windows Security."
)


def run_sandbox(pe_path, timeout):
    """Tạo thư mục chia sẻ riêng cho từng phiên Windows Sandbox."""
    if os.name != "nt":
        raise RuntimeError("Phân tích động yêu cầu Windows Sandbox trên Windows")
    with thu_muc_phien_sandbox() as temp:
        run_dir, out_dir = (os.path.join(temp, name) for name in ("in", "out"))
        os.mkdir(run_dir)
        os.mkdir(out_dir)
        try:
            shutil.copy2(pe_path, run_dir)
        except OSError as exc:
            if getattr(exc, "winerror", None) in (225, 226):
                raise RuntimeError(BLOCKED_MESSAGE) from exc
            raise
        config = ET.Element("Configuration")
        for key in ("VGpu", "Networking", "ClipboardRedirection", "PrinterRedirection",
                    "AudioInput", "VideoInput"):
            ET.SubElement(config, key).text = "Disable"
        folders = ET.SubElement(config, "MappedFolders")
        for host, guest, read_only in (
            (run_dir, r"C:\vao", "true"),
            (out_dir, r"C:\ra", "false"),
            (SANDBOX_DIR, r"C:\sandbox", "true"),
        ):
            folder = ET.SubElement(folders, "MappedFolder")
            ET.SubElement(folder, "HostFolder").text = host
            ET.SubElement(folder, "SandboxFolder").text = guest
            ET.SubElement(folder, "ReadOnly").text = read_only
        logon = ET.SubElement(config, "LogonCommand")
        ET.SubElement(logon, "Command").text = (
            r"powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "
            r"C:\sandbox\chay_mau_trong_sandbox.ps1 "
            f"-TimeoutSec {timeout} -CloseWhenDone"
        )
        wsb = os.path.join(temp, "FCGShield.wsb")
        ET.ElementTree(config).write(wsb, encoding="utf-8", xml_declaration=True)
        mo_cau_hinh_sandbox(wsb)
        result_file = os.path.join(out_dir, "behavior.json")
        deadline = time.monotonic() + timeout + 120
        while time.monotonic() < deadline:
            try:
                with open(result_file, encoding="utf-8-sig") as f:
                    behavior = json.load(f)
            except (FileNotFoundError, json.JSONDecodeError):
                time.sleep(1)
                continue
            if "error" in behavior:
                if (behavior.get("winerror") in (225, 226)
                        or "contains a virus or potentially unwanted software" in str(behavior["error"]).lower()):
                    raise RuntimeError(BLOCKED_MESSAGE)
                if behavior["error"] == "Khong tim thay tep mau trong Windows Sandbox.":
                    detail = (
                        "Bản sao tạm không còn trên máy chủ. Hãy kiểm tra Lịch sử bảo vệ của Windows Security."
                        if not os.path.isfile(os.path.join(run_dir, os.path.basename(pe_path)))
                        else "Sandbox không thấy tệp trong thư mục đầu vào."
                    )
                    raise RuntimeError("Mẫu chưa chạy. Không có dữ liệu hành vi. " + detail)
                raise RuntimeError(behavior["error"])
            if behavior.get("exit_code") in (-1073741515, 0xC0000135):
                raise RuntimeError(
                    "Mẫu không khởi chạy trong Windows Sandbox vì thiếu DLL phụ thuộc "
                    "(0xC0000135)."
                )
            behavior["pe_file"] = os.path.basename(pe_path)
            behavior["mode"] = "sandbox"
            return behavior
        raise TimeoutError(
            "Windows Sandbox chưa trả kết quả. Nếu còn cửa sổ Sandbox từ lần quét trước, "
            "hãy đóng phiên đó rồi thử lại."
        )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pe_file")
    ap.add_argument("--mode", choices=["local", "sandbox"], default="sandbox")
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--out", default=os.path.join(HERE, "..", "output"))
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    print(f"[*] Phan tich hanh vi ({args.mode}): {args.pe_file}")
    if args.mode == "local":
        behavior = run_local(args.pe_file, args.timeout)
    else:
        try:
            behavior = run_sandbox(args.pe_file, args.timeout)
        except (OSError, RuntimeError) as exc:
            ap.exit(1, f"{exc}\n")

    name = os.path.splitext(os.path.basename(args.pe_file))[0]
    out_json = os.path.join(args.out, f"{name}_behavior.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(behavior, f, indent=2, ensure_ascii=False)

    # dòng đặc trưng rút gọn để gộp vào pipeline phân loại
    feats = {
        "runtime_sec": behavior["runtime_sec"],
        "n_child_procs": len(behavior["child_processes"]),
        "n_network_conns": len(behavior["network_connections"]),
        "n_files_created": sum(len(v) for v in behavior["files_created"].values()),
        "registry_autorun_changed": int(bool(behavior["registry_autorun_changed"])),
    }
    csv_path = os.path.join(args.out, "behavior_features.csv")
    write_header = not os.path.exists(csv_path)
    with open(csv_path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["pe_file"] + list(feats))
        if write_header:
            w.writeheader()
        w.writerow({"pe_file": behavior["pe_file"], **feats})

    print(f"[+] Hanh vi: {json.dumps(feats, ensure_ascii=False)}")
    print(f"[+] Da luu: {out_json} + {csv_path}")


if __name__ == "__main__":
    main()
