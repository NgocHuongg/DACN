"""Chọn PE giữ riêng từ bộ nguồn đã gán nhãn trong Kali, không thực thi mẫu."""

import argparse
import csv
import hashlib
import os
import random
import subprocess
from pathlib import Path, PurePosixPath


ROOT = Path(__file__).resolve().parent
PREFIXES = {"Dataset/Benign/Benign test/": 0, "Dataset/Virus/Virus test/": 1}


def archive_cases(archive):
    output = subprocess.run(
        ["7z", "l", "-slt", str(archive)], check=True, capture_output=True, text=True,
    ).stdout
    for entry in output.split("\n\n"):
        props = dict(line.split(" = ", 1) for line in entry.splitlines() if " = " in line)
        filename = props.get("Path", "")
        for prefix, label in PREFIXES.items():
            if (filename.startswith(prefix) and filename.lower().endswith(".exe")
                    and "Size" in props and 16000 <= int(props["Size"]) <= 650000
                    and ".." not in PurePosixPath(filename).parts):
                yield filename, label


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("lab_dir", type=Path)
    parser.add_argument("--per-class", type=int, default=8)
    args = parser.parse_args()
    if os.name != "posix":
        parser.error("Chạy bước chuẩn bị này trong môi trường Kali đã có.")
    if args.per_class < 1:
        parser.error("--per-class phải là số dương")
    os.umask(0o077)
    args.lab_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (ROOT / "data" / "samples_map.csv").open(encoding="utf-8-sig", newline="") as stream:
        dike_hashes = {row["hash"].lower() for row in csv.DictReader(stream)}
    candidates = list(archive_cases(args.archive))
    rng = random.Random(2026)
    chosen = []
    basenames = set()
    for label in (0, 1):
        pool = sorted(path for path, kind in candidates if kind == label)
        rng.shuffle(pool)
        found = 0
        for name in pool:
            basename = PurePosixPath(name).name.casefold()
            if basename in basenames or any(ord(char) < 32 or char in '*?[]\\' for char in name):
                continue
            basenames.add(basename)
            chosen.append((name, label))
            found += 1
            if found == args.per_class * 2:
                break
    if not chosen:
        raise RuntimeError("Không tìm thấy PE có nhãn phù hợp trong archive")
    paths_file = ROOT / "results" / "pe_candidate_members.txt"
    paths_file.write_text("".join(f"{member}\n" for member, _ in chosen), encoding="utf-8")
    subprocess.run(
        ["unrar", "e", "-idq", "-o-", "-p-", str(args.archive),
         f"@{paths_file}", f"{args.lab_dir}/"],
        check=True, stdin=subprocess.DEVNULL,
    )
    kept = []
    seen = set()
    counts = {0: 0, 1: 0}
    for member, label in chosen:
        path = args.lab_dir / PurePosixPath(member).name
        if not path.is_file() or path.is_symlink():
            continue
        path.chmod(0o600)
        with path.open("rb") as stream:
            if stream.read(2) != b"MZ":
                continue
            stream.seek(0)
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest in dike_hashes or digest in seen or counts[label] >= args.per_class:
            continue
        counts[label] += 1
        seen.add(digest)
        kept.append({
            "sha256": digest, "label": label, "bytes": path.stat().st_size,
            "source": "Dataset.rar / " + member, "lab_path": str(path),
        })
    if not all(counts.values()):
        raise RuntimeError(f"Không đủ cả hai lớp PE ngoài DikeDataset: {counts}")
    with (ROOT / "data" / "pe_holdout.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(kept[0]))
        writer.writeheader()
        writer.writerows(kept)
    print(f"External labelled PE: {counts}; all hashes outside the Dike source manifest")


if __name__ == "__main__":
    main()
