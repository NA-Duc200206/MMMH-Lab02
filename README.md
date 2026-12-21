# Lab 02 — Ứng dụng Chia sẻ Ghi chú

Ứng dụng **client-server** chia sẻ ghi chú bảo mật hoạt động trong mạng nội bộ hoặc trên cùng một máy ([`docs/Lab02.pdf`](docs/Lab02.pdf)).

## Tính năng & cơ chế bảo mật

- **Xác thực người dùng:** Đăng ký, đăng nhập; lưu mật khẩu an toàn bằng hashing kết hợp salting/peppering; quản lý phiên làm việc bằng token bảo mật (JWT).
- **Mã hóa phía client:** Mã hóa ghi chú (tập tin bất kỳ như `.txt`, `.pdf`, `.docx`, ...) ở client bằng AES với mode đảm bảo cả tính bí mật và tính toàn vẹn; mỗi ghi chú dùng một khóa riêng; giải mã ghi chú cá nhân hoặc được chia sẻ.
- **Mã hóa đầu-cuối (E2EE):** Dùng trao đổi khóa Diffie-Hellman tạo khóa phiên duy nhất cho mỗi lần chia sẻ và hủy khóa sau khi sử dụng.
- **Quản lý ghi chú & giới hạn truy cập:** Tạo và xác thực URL tạm thời gắn metadata (thời gian hết hạn, số lượt truy cập, yêu cầu xác thực...); tự động chặn/xóa dữ liệu hết hạn; hỗ trợ liệt kê, hủy chia sẻ và xóa ghi chú (CLI hoặc GUI).

## Kỹ thuật & kiểm thử

- **Ngôn ngữ & thư viện:** Triển khai bằng **C++**, **Rust**, hoặc **Go** kết hợp các thư viện mật mã chuẩn, phổ biến.
- **Kiểm thử:** Bao gồm các kịch bản kiểm tra xác thực (kể cả lỗi), mã hóa/giải mã & bảo vệ khóa, liên kết hết hạn và trao đổi khóa/khóa phiên E2EE.

## Cấu trúc thư mục

```text
MMMH-Lab02/
├── docs/       # Đề bài Lab02.pdf
├── source/     # Mã nguồn ứng dụng (C++17)
├── report/     # Báo cáo LaTeX
└── README.md
```

## Biên dịch và chạy

```bash
cmake -S source -B build
cmake --build build
```

Chạy `./build/secure_notes` (Visual Studio: `build\Debug\secure_notes.exe`). Hoặc dùng g++ trực tiếp:

```bash
g++ -std=c++17 source/*.cpp -o secure_notes
```

## Tiến độ

- [x] Giao diện dòng lệnh (đang chạy với `MockService`: dữ liệu trong RAM, chưa mã hóa)
- [ ] Đăng ký/đăng nhập, JWT
- [ ] Mã hóa AES phía client
- [ ] Server và URL chia sẻ có thời hạn
- [ ] Mã hóa đầu-cuối (Diffie-Hellman)
- [ ] Kiểm thử, báo cáo
