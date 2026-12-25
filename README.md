# ĐACN — Phân loại mã độc dựa trên đồ thị lời gọi hàm (FCG) với GraphSAGE – GATv2

Mã nguồn, dữ liệu và báo cáo của đồ án chuyên ngành.

## Cấu trúc

```
Code/                 Mã nguồn pipeline và ứng dụng FCG Shield
  fcg_shield.py       Giao diện quét tệp PE
  scanner.py          Mô hình GraphSAGE – GATv2 và luồng quét
  extract_fcg.py      Trích đồ thị lời gọi hàm tĩnh bằng angr
  train_gnn.py        Huấn luyện mô hình từ FCG
  graph_features.py   Dựng tensor và chuẩn hóa đặc trưng
  dynamic_extract.py  Trích xuất hành vi (tùy chọn, chạy trong Windows Sandbox)
  sandbox/            Kịch bản chạy mẫu trong Windows Sandbox
  model.pt            Trọng số mô hình đã huấn luyện
  api.json            Từ vựng 128 API dùng làm đặc trưng
  results/            Số liệu huấn luyện, dự đoán và kết quả quét demo
  data/               Bảng chia dữ liệu và danh sách mẫu giữ riêng
DuLieu/               Toàn bộ dữ liệu thực nghiệm
  DikeDataset/        Nhãn và 1.739 đồ thị FCG đã trích sẵn (nodes, edges, stats)
  MalNet-Tiny/        Dữ liệu cho thí nghiệm khái quát liên miền
  MalwareBazaar/      Bốn mẫu độc nén ngoài tập huấn luyện, dùng đối chiếu
  WindowsApp/         Nhị phân Windows lành dùng làm mẫu sạch
BaoCao/               Báo cáo ĐACN, câu hỏi phản biện và đối chiếu thực nghiệm
```

## Cài đặt và chạy

```bash
pip install -r Code/requirements.txt
```

- Chạy ứng dụng quét: mở `Code/RUN.bat` hoặc `python Code/fcg_shield.py`.
- Huấn luyện lại: `python Code/train_gnn.py` (đọc đồ thị từ `DuLieu/DikeDataset/graphs`).
- Trích FCG cho tệp PE mới cần angr và Kali WSL; xem hướng dẫn trong `Code/README.md`.

## Ghi chú về dữ liệu

- Dữ liệu huấn luyện là các đồ thị FCG dạng CSV (nút, cạnh, thống kê) cùng tệp nhãn.
- Tệp PE gốc của DikeDataset không đưa vào repo vì vượt giới hạn 100 MB mỗi tệp của GitHub. Tải trực tiếp bản nén `Dataset.rar` (2,23 GB, nguồn figshare chính thức của DikeDataset):
  https://ndownloader.figshare.com/files/12149696
  Cách tải chính thức theo script của bộ dữ liệu: https://github.com/iosifache/DikeDataset/blob/main/others/scripts/get_files.sh
- Các tệp mẫu độc trong `DuLieu/MalwareBazaar` chỉ phục vụ đối chiếu ngoài tập huấn luyện. Chỉ phân tích tĩnh, không thực thi trên máy thật.
