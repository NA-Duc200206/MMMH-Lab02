# Checklist TODO theo từng Thành viên — Dự án `SecNote`

Mỗi thành viên chỉ cần điền code vào đúng các file được liệt kê ở phần của mình, đánh dấu `[x]` khi hoàn thành, và kiểm tra build + test trước khi tạo Pull Request.

Xem chi tiết công dụng từng hàm tại [codebase-guide.md](codebase-guide.md) và hợp đồng API/DB tại [project-plan.md](plan/project-plan.md).

---

## Quy trình nhanh cho mỗi thành viên

```bash
# 1. Tạo nhánh riêng cho phần của mình
git checkout -b feat/partX-...

# 2. Sau khi code xong, build và chạy test
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

- **Không tự ý đổi chữ ký** trong các file dùng chung (`auth_types.h`, `note_types.h`, `database.cpp`, `config.h`, `clock.h`) nếu chưa báo nhóm.
- **Hai file cần phối hợp khi sửa chung:** `source/server/main_server.cpp` và `source/client/cli_controller.cpp` (chỉ thêm đúng phần cấu hình/lệnh của mình để dễ merge).

---

## Phần 1 — Thành viên 1: Xác thực người dùng & Quản lý phiên

- [ ] `source/server/auth/password_hasher.cpp` — Cài `hashPassword` và `verifyPassword` bằng Argon2id + random salt + server `pepper_` (`libsodium`).
- [ ] `source/server/auth/jwt_manager.cpp` — Cài `issueToken`, `verifyToken` (kiểm tra chữ ký constant-time & hạn `exp`), `revokeToken`, `isRevoked` (`jti` denylist).
- [ ] `source/server/auth/user_repository.cpp` — Cài CRUD bảng `users`: `insertUser`, `findByUsername`, `findById`, `usernameExists`.
- [ ] `source/server/auth/auth_service.h` & `source/server/auth/auth_service.cpp` — Nối `UserRepository`, `PasswordHasher`, `JwtManager`; cài `verify`, `registerUser`, `login`, `logout`.
- [ ] `source/server/routes/auth_routes.cpp` — Thay stub `501` bằng handler thật cho 3 endpoint `POST /api/v1/auth/register`, `/login`, `/logout`.
- [ ] `source/server/main_server.cpp` *(phối hợp chung)* — Đọc `SECNOTE_AUTH_PEPPER` và `SECNOTE_JWT_SECRET` từ biến môi trường truyền vào `AuthService`.
- [ ] `source/client/auth_client.cpp` — Cài `registerUser`, `login`, `logout`, và lưu/đọc/xóa file phiên cục bộ (`saveSession`, `loadSession`, `clearSession`, quyền file `0600`).
- [ ] `source/client/cli_controller.cpp` *(phối hợp chung)* — Nối 3 lệnh CLI: `register`, `login`, `logout`.
- [ ] `test/unit/test_part1_auth.cpp` — Viết test đăng ký, trùng username, sai mật khẩu, JWT hợp lệ/hết hạn/sai chữ ký/đã logout.

---

## Phần 2 — Thành viên 2: Mã hóa phía Client, Quản lý ghi chú & CLI

- [ ] `source/common/crypto_aes_gcm.cpp` — Cài `encryptAes256Gcm` và `decryptAes256Gcm` bằng OpenSSL EVP AES-256-GCM (IV 12 byte CSPRNG, tag 16 byte, xác thực AAD).
- [ ] `source/server/notes/note_service.h` & `source/server/notes/note_service.cpp` — Cài `noteExists`, `isOwner`, `deleteNoteById`, `listNotes`; bổ sung thêm `uploadNote` và `getNote` (lưu/đọc blob trong `storage/`).
- [ ] `source/server/routes/note_routes.cpp` — Thay stub `501` bằng handler thật cho 4 endpoint `POST/GET /api/v1/notes`, `GET/DELETE /api/v1/notes/:note_id` (đều kiểm tra `auth_verifier.verify(req)`).
- [ ] `source/client/note_client.h` & `source/client/note_client.cpp` — Dẫn xuất Master Key từ mật khẩu + `kdf_salt`, sinh `note_key` riêng cho từng file, bọc khóa và cài upload/list/download/delete ghi chú.
- [ ] `source/client/cli_controller.cpp` *(phối hợp chung)* — Nối 4 lệnh CLI: `upload`, `list`, `download`, `delete`.
- [ ] `test/fixtures/` — Bổ sung file mẫu `.pdf`, `.docx` bên cạnh `test/fixtures/sample.txt`.
- [ ] `test/unit/test_part2_crypto.cpp` — Viết test mã hóa/giải mã chính xác `.txt`/`.pdf`/`.docx`, sửa 1 bit ciphertext/IV/tag/AAD phải thất bại, xác nhận server không lưu khóa plaintext.

---

## Phần 3 — Thành viên 3: Mã hóa đầu-cuối (E2EE — Diffie-Hellman)

- [ ] `source/common/crypto_dh.cpp` — Cài `generateX25519KeyPair` và `deriveSessionKey` bằng OpenSSL X25519 + HKDF-SHA256.
- [ ] `source/server/e2ee/e2ee_service.h` & `source/server/e2ee/e2ee_service.cpp` — Thêm hàm lưu/lấy `users.public_key` và CRUD bảng `e2ee_shares`.
- [ ] `source/server/routes/e2ee_routes.cpp` — Thay stub `501` bằng handler thật cho 5 endpoint: `PUT /api/v1/e2ee/public-key`, `GET /api/v1/e2ee/public-key/:username`, `POST/GET /api/v1/e2ee/shares`, `DELETE /api/v1/e2ee/shares/:e2ee_share_id`.
- [ ] `source/client/e2ee_client.h` & `source/client/e2ee_client.cpp` — Cài đăng ký public key, trao đổi khóa X25519 tạo khóa phiên duy nhất, bọc khóa ghi chú, nhận & giải mã; gọi `clearKeyBuffer()` hủy khóa phiên ngay sau khi sử dụng.
- [ ] `source/client/cli_controller.cpp` *(phối hợp chung)* — Nối lệnh CLI `e2ee-share` (và lệnh nhận/liệt kê ghi chú E2EE nếu tách riêng).
- [ ] `test/unit/test_part3_e2ee.cpp` — Viết test 2 bên trao đổi tạo cùng khóa phiên, 2 phiên khác nhau ra khóa khác nhau, giải mã đúng payload chia sẻ, khóa phiên bị xóa sạch sau khi dùng.

---

## Phần 4 — Thành viên 4: Kiểm soát thời gian truy cập

- [ ] `source/common/share_url.cpp` — Cài `buildShareUrlBase`, `appendKeyFragment`, `stripFragment`, `parseShareUrl`.
- [ ] `source/server/access_control/share_crypto.cpp` — Cài `generateShareId` (128-bit CSPRNG), `buildCanonicalPayload`, `computeHmacSig` (HMAC-SHA256), `verifyHmacSig` (so sánh constant-time `CRYPTO_memcmp`).
- [ ] `source/server/access_control/share_repository.cpp` — Cài CRUD bảng `share_links` và `atomicTryConsume` (SQLite conditional `UPDATE` nguyên tử chống race condition vượt `max_views`).
- [ ] `source/server/access_control/share_service.cpp` — Cài `createShare`, `listShares`, `getShareMeta`, `accessShare`, `revokeShare`, `purgeExpired` (gồm lazy cleanup và `auto_delete_note`).
- [ ] `source/server/access_control/expiration_sweeper.cpp` — Cài `start`, `stop`, `sweepOnce`, `runLoop` (luồng nền dọn dữ liệu hết hạn bằng `std::condition_variable`).
- [ ] `source/server/routes/share_routes.cpp` — Thay stub `501` bằng handler thật cho 5 endpoint `/api/v1/shares*` và ánh xạ `ShareError` → HTTP `400`/`401`/`403`/`404`/`410`.
- [ ] `source/client/share_client.cpp` — Cài `createShareLink` (sinh `share_key`, ghép `#k=`), `listShareLinks`, `revokeShareLink`, `openShareUrl` (tách `#k=` cục bộ rồi giải mã).
- [ ] `source/client/cli_controller.cpp` *(phối hợp chung)* — Nối 4 lệnh CLI: `share`, `shares`, `revoke`, `open-url`.
- [ ] `test/unit/test_part4_access_control.cpp` — Viết test: happy path, hết hạn TTL, hết lượt `max_views`, race condition đa luồng, thu hồi (revoke), `require_auth`, sửa tham số URL (tamper), Zero-Knowledge (không gửi `#k=`), và tự xóa bằng `ExpirationSweeper`.

---

## Checklist chung cả nhóm (Tích hợp, Báo cáo & Nộp bài)

- [ ] **Tích hợp end-to-end:** Chạy thông suốt luồng `register` → `login` → `upload` → `e2ee-share` / `share` → `open-url` → `revoke` → `delete` → `logout` trên cùng một server.
- [ ] **Báo cáo LaTeX (`report/main.tex`):**
  - [ ] Thành viên 1 viết mục `2.2.1` (Xác thực & phiên) + kết quả test `Xác thực`.
  - [ ] Thành viên 2 viết mục `2.2.2` (Mã hóa phía client) + kết quả test `Mã hóa / Giải mã`.
  - [ ] Thành viên 3 viết mục `2.2.3` (E2EE Diffie-Hellman) + kết quả test `Mã hóa đầu-cuối`.
  - [ ] Thành viên 4 viết mục `2.2.4` (Kiểm soát truy cập theo thời gian) + kết quả test `Giới hạn truy cập`.
  - [ ] Cả nhóm điền bảng đóng góp, bảng **tên & phiên bản chính xác** của compiler/thư viện, sơ đồ luồng hoạt động, thách thức & giải pháp, cải tiến tương lai (**không chèn mã nguồn**).
  - [ ] Biên dịch ra `report/main.pdf` bằng `XeLaTeX` không lỗi.
- [ ] **Đóng gói & kiểm chứng cuối cùng:**
  - [ ] Tạo `<MSSV1-MSSV2-MSSV3-MSSV4>.zip` gồm `project_02_source/`, `project_02_report/`, `project_02_test/` (không dính `build/`, `*.db`, `storage/`, `.env`).
  - [ ] Giải nén ra thư mục mới, biên dịch sạch `project_02_source/` bằng CMake và chạy lại toàn bộ kiểm thử trước khi nộp.
