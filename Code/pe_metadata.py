"""Đọc tiêu đề và thông tin nhận diện PE bằng thư viện chuẩn."""

import hashlib
import os
import struct


def read_pe_metadata(path):
    with open(path, "rb") as stream:
        dos_header = stream.read(64)
        if len(dos_header) != 64 or dos_header[:2] != b"MZ":
            raise ValueError("Tệp không có tiêu đề DOS của PE")
        stream.seek(struct.unpack_from("<I", dos_header, 60)[0])
        if stream.read(4) != b"PE\x00\x00":
            raise ValueError("Tệp không có chữ ký PE hợp lệ")
        stream.seek(0)
        return {
            "sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
            "kich_thuoc": os.fstat(stream.fileno()).st_size,
        }
