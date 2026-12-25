# Quay demo FCG Shield

Mở QUAY_VIDEO.bat, bấm **Quét mẫu demo**. Giữ Kali WSL và đường dẫn PE hiện tại. Ba tệp được quét lần lượt. Bấm đúp một dòng để xem đồ thị lời gọi hàm và chuyển sang tab Mạng nơ-ron. Mẫu lớn nhất cần vài phút. QUAY_DEMO_MALWAREBAZAAR.bat quét đủ 4 tệp để đối chiếu. QUAY_DEMO.bat là bài kiểm tra khác với Winwebsec.

## Phương pháp

Ứng dụng đọc PE thật trong Kali bằng angr, trích FCG mới khi quét tĩnh và không thực thi mẫu. GNN sử dụng tối đa 1.536 nút, đặc trưng hiện diện 128 API học từ train. Hai lớp GraphSAGE rồi GATv2, tổng hợp trung bình và cực đại trên các hàm gọi API trong từ vựng, dùng toàn bộ nút đã chọn nếu không có hàm phù hợp. Linear và softmax cho điểm độc. SHA-256 chỉ dùng quản lý dữ liệu và kiểm tra trùng lặp. Danh sách presentation.json chỉ chứa đường dẫn.

## Đọc kết quả

Điểm độc là điểm softmax, không phải xác suất đã hiệu chuẩn. Vạch trên biểu đồ là ngưỡng dùng chung cho mọi PE. Phiên bản v8 giữ ngưỡng mặc định 50%. Bản v8_recall dùng cùng trọng số, chọn ngưỡng trên tập validation Dike bằng cách cho phép tối đa 5% báo nhầm trong 112 tệp lành. Điểm cao thứ sáu là 20,8685%, dùng điều kiện lớn hơn nghiêm ngặt. Ngưỡng được tính bằng calibrate.py từ validation.csv. Báo cáo training_metrics.json và test_predictions.csv giữ số liệu gốc tại 50%. Xem results/calibration.json để biết kết quả áp dụng ngưỡng mới.

| Ngưỡng | Phát hiện trên test Dike | Báo nhầm trên test Dike | Macro-F1 |
|---|---:|---:|---:|
| 50% | 95/97 | 3/112 | 97,60% |
| 20,8685% | 97/97 | 8/112 | 96,17% |

Bốn PE MalwareBazaar ở ngoài tập train. Các mẫu đã được xem kết quả nhiều lần trong quá trình chọn cấu hình. Video minh họa những trường hợp được chọn sau khi quét. Để ước lượng khả năng tổng quát hóa cần đánh giá thêm trên một tập mới chưa dùng trong phát triển. Kết quả đầy đủ của từng lần quét nằm trong results/ui_demo-malwarebazaar.json và results/ui_demo.json. Bảng so sánh mọi phiên bản nằm ở results/baseline/ui_comparison.csv.
