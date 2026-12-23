# Lab 02 — Ứng dụng Chia sẻ Ghi chú (`SecNote`)

Ứng dụng **client-server** chia sẻ ghi chú bảo mật hoạt động trong mạng nội bộ hoặc trên cùng một máy ([`docs/Lab02.pdf`](docs/Lab02.pdf)).

Hướng dẫn chi tiết & TODO từng phần: [`docs/GUIDE.md`](docs/GUIDE.md).

## Cấu trúc thư mục

```text
MMMH-Lab02/
├── docs/                 # Lab02.pdf, GUIDE.md
├── project_02_source/
│   ├── CMakeLists.txt
│   ├── cmake/            # auth.cmake, net.cmake
│   ├── common/           # note_service.h (giao diện chung của nhóm)
│   ├── auth/             # Phần 1 (Argon2id, JWT, UserStore, AuthService)
│   ├── server/           # http_server, server_db, routes, share_service, main_server
│   └── client/           # cli, mock_service, api_client, remote_note_service, main_{local,client}
├── project_02_test/      # test_auth.cpp, test_adapter.cpp, test_server_http.cpp
├── project_02_report/    # Báo cáo LaTeX (XeLaTeX)
└── README.md
```

## Biên dịch, chạy và kiểm thử

```bash
# Build 3 binary: secure_notes (local), secnote_server, secnote_client
cmake -S project_02_source -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j

# Chạy Client-Server thật (Auth đã nối qua HTTP)
./build/secnote_server          # Terminal 1
./build/secnote_client          # Terminal 2

# Chạy test (63/63 PASS)
cmake -S project_02_test -B build-test -DCMAKE_BUILD_TYPE=Debug
cmake --build build-test -j
ctest --test-dir build-test --output-on-failure
```

## Tiến độ

- [x] Giao diện dòng lệnh (`cli.{h,cpp}` + `NoteService`)
- [x] Xác thực người dùng, Argon2id + pepper, JWT HS256, SQLite & test (`auth/` + `test_auth.cpp`)
- [x] Tầng HTTP Client–Server nối thật với `AuthService` (`secnote_server`, `secnote_client`, `test_server_http.cpp`)
- [x] Mã hóa AES-256-GCM phía client & API `/api/v1/notes*` (Phần 2)
- [ ] Mã hóa đầu-cuối X25519 Diffie-Hellman & API `/api/v1/e2ee/*` (Phần 3)
- [x] URL chia sẻ tạm thời Zero-Knowledge & API `/api/v1/shares*` (Phần 4)
- [ ] Báo cáo `project_02_report/main.pdf` & đóng gói nộp bài
