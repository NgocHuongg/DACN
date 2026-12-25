"""Trích FCG mới trong Kali từ PE trong thư mục kiểm thử đã chuẩn bị."""

import json
import sys
from pathlib import Path

import extract_fcg
from pe_metadata import read_pe_metadata


def main():
    root = Path("/home/SeverusSnape/dacn/SanPham_Backup_GNN/pe_test").resolve()
    path = Path(sys.argv[1]).resolve(strict=True)
    out = Path(sys.argv[2]).resolve(strict=True)
    backup = Path(__file__).resolve().parent
    if (not path.is_relative_to(root) or path.suffix.lower() != ".exe"
            or not out.is_relative_to(backup) or not out.is_dir()):
        raise ValueError("Cần PE và thư mục đầu ra thuộc phiên phân tích backup")
    metadata = read_pe_metadata(path)
    sys.argv = [sys.argv[0], str(path), "--out", str(out)]
    extract_fcg.main()
    (out / "pe_metadata.json").write_text(json.dumps(metadata), encoding="utf-8")


if __name__ == "__main__":
    main()
