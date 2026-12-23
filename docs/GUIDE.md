# Hướng dẫn & TODO Dự án `SecNote` (`project_02_source`)

Cấu trúc đã được thu gọn tối đa, giữ nguyên **100% 20 file gốc của nhóm** (Phần 1 `auth/` + CLI `client/cli.*` + test `test_auth.cpp`, `test_adapter.cpp`). Chuẩn **C++17**.

---

## 1. Luồng hoạt động

```text
[Client: cli.cpp] ──► RemoteNoteService (: NoteService) ──► ApiClient (libcurl, cắt #k=)
                                                                 │ HTTP + Bearer JWT
                                                                 ▼
[Server: main_server.cpp] ◄── HttpServer (libmicrohttpd) + HttpRouter
       ├── /api/v1/health   ──► 200 {"status":"ok"}
       ├── /api/v1/auth/*   ──► AuthService (CỦA THẮNG - ĐÃ NỐI THẬT!)
       ├── /api/v1/notes/*  ──► NoteStore (ĐÃ NỐI THẬT!)
       ├── /api/v1/e2ee/*   ──► TODO Phần 3
       └── /api/v1/shares/* ──► ShareService (ĐÃ NỐI THẬT!)
```

---

## 2. Build, chạy và test

```bash
cmake -S project_02_source -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j

./build/secnote_server          # Terminal 1
./build/secnote_client          # Terminal 2 (hoặc ./build/secure_notes để chạy cục bộ)

cmake -S project_02_test -B build-test -DCMAKE_BUILD_TYPE=Debug
cmake --build build-test -j
ctest --test-dir build-test --output-on-failure
```

| Biến môi trường | Mặc định | Mục đích |
| :--- | :--- | :--- |
| `SECNOTE_HOST` / `SECNOTE_PORT` | `127.0.0.1` / `8080` | Địa chỉ lắng nghe của `secnote_server`. |
| `SECNOTE_DB_PATH` | `data/notes.db` | File SQLite dùng chung (`users`/`revoked_tokens` + `notes`/`e2ee_*`/`share_links`). |
| `SECNOTE_STORAGE_DIR` | `storage` | Thư mục lưu blob ciphertext trên đĩa. |
| `SECNOTE_SERVER_URL` | `http://127.0.0.1:8080` | URL server mà `secnote_client` kết nối tới. |

---

## 3. TODO theo từng Phần

- **Phần 1 — Xác thực & Phiên *(ĐÃ XONG & ĐÃ NỐI HTTP)***
  - `project_02_source/auth/*` (`auth_service`, `auth_note_service`, `password_hasher`, `token_service`, `user_store`, `secret_file`).
  - `project_02_source/server/routes.cpp` (`POST /api/v1/auth/{register,login,logout}` + `verifyBearer()`).
  - `project_02_test/test_auth.cpp`, `test_adapter.cpp`, `test_server_http.cpp`.

- **Phần 2 — Mã hóa Client & Ghi chú *(ĐÃ XONG & ĐÃ NỐI HTTP)***
  - [x] Cài mã hóa/giải mã AES-256-GCM (`common/crypto_utils.{h,cpp}` — khóa riêng từng ghi chú, bọc khóa bằng Master Key dẫn xuất từ Argon2id) và nối `upload`/`listNotes`/`download`/`remove` trong `client/remote_note_service.cpp`.
  - [x] Lưu trữ ciphertext trên đĩa & metadata trong SQLite (`server/note_store.{h,cpp}`, bảng `user_kdf_salts` trong `server/server_db.{h,cpp}`) và nối `/api/v1/notes*` trong `server/routes.cpp`.
  - [x] Thêm test vào `project_02_test/test_note_encryption.cpp`.

- **Phần 3 — E2EE Diffie-Hellman *(TODO)***
  - [ ] Cài trao đổi khóa Diffie-Hellman (X25519) + HKDF tạo khóa phiên duy nhất, hủy khóa phiên sau khi dùng; nối `shareToUser`/`receive` trong `client/remote_note_service.cpp`.
  - [ ] Thay stub `501` của `/api/v1/e2ee/*` trong `server/routes.cpp` (bảng `e2ee_public_keys`, `e2ee_shares`).
  - [ ] Thêm test vào `project_02_test/`.

- **Phần 4 — Kiểm soát thời gian truy cập *(ĐÃ XONG & ĐÃ NỐI HTTP)***
  - [x] `project_02_source/server/share_service.{h,cpp}` — Cài helper URL (`buildShareUrlBase`, `appendKeyFragment`, `stripFragment`, `parseShareUrl`), sinh `share_id` 128-bit CSPRNG, CRUD `share_links`, atomic `UPDATE` chống race condition `max_views`, lazy cleanup khi hết hạn (`410 Gone`).
  - [x] `project_02_source/server/routes.cpp` — Nối 4 endpoint `/api/v1/shares*`.
  - [x] `project_02_source/client/remote_note_service.{h,cpp}` — Cài `share`, `shareWithTtlSeconds`, `openUrl`, `revoke` (ghép/tách `#k=` cục bộ ở client).
  - [x] Thêm test hết hạn TTL, hết lượt, race condition, `require_auth`, thu hồi vào `project_02_test/test_access_control.cpp`.

> Gợi ý Base64: `libsodium` đã có sẵn `sodium_bin2base64` / `sodium_base642bin` (không cần tự viết lại).
