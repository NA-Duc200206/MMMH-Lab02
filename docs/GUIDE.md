# Hướng dẫn & Checklist Dự án `SecNote` (Lab 02)

Tài liệu duy nhất tổng hợp: cách build/chạy, luồng gọi hàm, **file cần sửa (TODO)** và **công dụng từng hàm** cho cả 4 thành viên.

Xem thêm: [project-plan.md](plan/project-plan.md) · [Lab02.pdf](Lab02.pdf)

---

## 1. Build, chạy và test nhanh

```bash
# Build & chạy test từ thư mục gốc
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure

# Chạy server (Terminal 1) & client (Terminal 2)
./build/source/secnote_server
./build/source/secnote_client --help
./build/source/secnote_client health

# Kiểm tra build độc lập source/ (mô phỏng lúc nộp project_02_source/)
cmake -S source -B /tmp/secnote_src_check -DCMAKE_BUILD_TYPE=Debug
cmake --build /tmp/secnote_src_check -j
rm -rf /tmp/secnote_src_check
```

### Biến môi trường cấu hình
| Biến môi trường | Mặc định | Mục đích |
| :--- | :--- | :--- |
| `SECNOTE_HOST` / `SECNOTE_PORT` | `127.0.0.1` / `8080` | Địa chỉ lắng nghe của server. |
| `SECNOTE_DB_PATH` | `data/secnote.db` | Đường dẫn file SQLite database. |
| `SECNOTE_STORAGE_DIR` | `storage` | Thư mục lưu file ciphertext của ghi chú. |
| `SECNOTE_AUTH_PEPPER` | *(rỗng nếu dev)* | Chuỗi pepper phía server ghép vào mật khẩu trước khi băm Argon2id. |
| `SECNOTE_JWT_SECRET` | Sinh ngẫu nhiên CSPRNG | Khóa bí mật ký/xác thực JWT (>= 32 byte). |
| `SECNOTE_SERVER_URL` | `http://127.0.0.1:8080` | URL server mà CLI client kết nối tới. |

> Quy ước branch: `feat/part1-auth`, `feat/part2-notes`, `feat/part3-e2ee`, `feat/part4-access-control`. Trước khi mở PR, chạy `cmake --build build -j && ctest --test-dir build --output-on-failure`.

---

## 2. Luồng gọi hàm tổng quát

```mermaid
flowchart LR
    CLI["CliController::run()"] --> C["*Client (Auth/Note/E2ee/Share)"]
    C --> API["ApiClient (libcurl)"]
    API -->|"HTTP + Bearer JWT"| SRV["HttpServer (libmicrohttpd)"]
    SRV --> RTR["HttpRouter::dispatch()"]
    RTR --> RT["register*Routes()"]
    RT --> AUTH["IAuthVerifier::verify()"]
    RT --> SVC["*Service (Auth/Note/E2ee/Share)"]
    SVC --> DB["Database (SQLite3)"]
```

- **Mỗi phần chỉ gồm 3 mảnh chính:** `Service` (nghiệp vụ + SQLite) → `Routes` (HTTP endpoints) → `Client` (gọi API + crypto cục bộ) + 1 file test.

---

## 3. Việc cần làm & công dụng từng hàm theo 4 Phần

### Phần 1 — Thành viên 1: Xác thực người dùng & Quản lý phiên

**Checklist file cần sửa:**
- [ ] `source/server/auth/jwt_manager.cpp` — Ký/xác thực JWT HS256 & kiểm tra hạn `exp`.
- [ ] `source/server/auth/auth_service.cpp` — Băm Argon2id + salt + pepper (`libsodium`), CRUD bảng `users`, gọi `JwtManager`.
- [ ] `source/server/routes/auth_routes.cpp` — Thay stub `501` cho `POST /api/v1/auth/register` & `POST /api/v1/auth/login`.
- [ ] `source/client/auth_client.cpp` — Gọi API đăng ký/đăng nhập và lưu/đọc/xóa file session (`0600`).
- [ ] `source/client/cli_controller.cpp` *(phối hợp chung)* — Nối lệnh `register`, `login`.
- [ ] `test/unit/test_part1_auth.cpp` — Test đăng ký, trùng username, sai mật khẩu, JWT hợp lệ/hết hạn/sai chữ ký.

| File | Hàm | Đầu vào → Đầu ra | Công dụng |
| :--- | :--- | :--- | :--- |
| `server/auth/jwt_manager.{h,cpp}` | `issueToken` | `(AuthContext, now_unix)` → `string` | Ký và phát hành JWT chứa `sub`, `username`, `iat`, `exp`. |
| `server/auth/jwt_manager.{h,cpp}` | `verifyToken` | `(token, now_unix)` → `optional<JwtClaims>` | Kiểm tra chữ ký (constant-time) & hạn `exp`; trả `nullopt` nếu sai. |
| `server/auth/auth_service.{h,cpp}` | `verify` | `HttpRequest` → `optional<AuthContext>` | Đọc `Bearer JWT`, xác thực qua `JwtManager` (middleware dùng chung cả 4 phần). |
| `server/auth/auth_service.{h,cpp}` | `registerUser` | `(username, password)` → `RegisterResult` | Kiểm tra trùng, băm Argon2id + pepper, sinh `kdf_salt`, lưu bảng `users`. |
| `server/auth/auth_service.{h,cpp}` | `login` | `(username, password)` → `LoginResult` | Đối chiếu hash Argon2id + pepper, cấp JWT và trả kèm `kdf_salt`. |
| `client/auth_client.{h,cpp}` | `registerUser` / `login` | `(username, password, err*)` | Gọi API đăng ký / đăng nhập (`AuthSession` chứa `jwt_token` + `kdf_salt`). |
| `client/auth_client.{h,cpp}` | `saveSession` / `loadSession` / `clearSession` | `(session, path)` | Lưu, đọc và xóa file phiên cục bộ để các lệnh CLI sau tái sử dụng JWT. |

---

### Phần 2 — Thành viên 2: Mã hóa phía Client, Ghi chú & CLI

**Checklist file cần sửa:**
- [ ] `source/common/crypto_aes_gcm.cpp` — Cài AES-256-GCM bằng OpenSSL EVP (IV 12 byte CSPRNG, tag 16 byte, AAD).
- [ ] `source/server/notes/note_service.{h,cpp}` — CRUD bảng `notes` + lưu/đọc/xóa file ciphertext trong `storage/`.
- [ ] `source/server/routes/note_routes.cpp` — Thay stub `501` cho `POST/GET /api/v1/notes`, `GET/DELETE /api/v1/notes/:note_id`.
- [ ] `source/client/note_client.{h,cpp}` — Dẫn xuất Master Key từ mật khẩu + `kdf_salt`, sinh `note_key` riêng, bọc khóa, upload/list/download/delete.
- [ ] `source/client/cli_controller.cpp` *(phối hợp chung)* — Nối lệnh `upload`, `list`, `download`, `delete`.
- [ ] `test/fixtures/` (thêm `.pdf`, `.docx`) & `test/unit/test_part2_crypto.cpp` — Test mã hóa/giải mã nguyên vẹn, sửa 1 bit thất bại, bảo vệ khóa.

| File | Hàm | Đầu vào → Đầu ra | Công dụng |
| :--- | :--- | :--- | :--- |
| `common/crypto_aes_gcm.{h,cpp}` | `encryptAes256Gcm` | `(plaintext, key, aad)` → `AesGcmEncrypted` | Mã hóa AES-256-GCM, tự sinh IV 12 byte mới, trả `{ciphertext, iv, auth_tag}`. |
| `common/crypto_aes_gcm.{h,cpp}` | `decryptAes256Gcm` | `(encrypted, key, aad)` → `vector<uint8_t>` | Xác thực tag + AAD rồi giải mã; ném lỗi nếu sai khóa hoặc bị sửa dữ liệu. |
| `server/notes/note_service.{h,cpp}` | `noteExists` / `isOwner` | `(note_id)` / `(user_id, note_id)` → `bool` | Kiểm tra ghi chú tồn tại & quyền sở hữu (Phần 4 gọi khi tạo link). |
| `server/notes/note_service.{h,cpp}` | `listNotes` / `deleteNoteById` | `(owner_id)` / `(note_id)` | Liệt kê ghi chú; xóa bản ghi trong `notes` và file ciphertext trên đĩa. |
| `client/note_client.{h,cpp}` | `uploadNote` *(+ list/download/delete)* | `(token, file_path)` → `bool` | Đọc file, mã hóa bằng `note_key` riêng, bọc khóa bằng Master Key, gửi lên server. |

---

### Phần 3 — Thành viên 3: Mã hóa đầu-cuối (E2EE — Diffie-Hellman)

**Checklist file cần sửa:**
- [ ] `source/common/crypto_dh.cpp` — Cài `generateX25519KeyPair` và `deriveSessionKey` (X25519 + HKDF-SHA256).
- [ ] `source/server/e2ee/e2ee_service.{h,cpp}` — Lưu/lấy `users.public_key` và CRUD bảng `e2ee_shares`.
- [ ] `source/server/routes/e2ee_routes.cpp` — Thay stub `501` cho 5 endpoint `/api/v1/e2ee/*`.
- [ ] `source/client/e2ee_client.{h,cpp}` — Trao đổi khóa X25519, bọc khóa ghi chú, nhận & giải mã; gọi `clearKeyBuffer()` hủy khóa phiên ngay sau khi dùng.
- [ ] `source/client/cli_controller.cpp` *(phối hợp chung)* — Nối lệnh `e2ee-share`.
- [ ] `test/unit/test_part3_e2ee.cpp` — Test 2 bên tạo cùng khóa phiên, 2 phiên ra khóa khác nhau, giải mã đúng, khóa phiên bị xóa sạch.

| File | Hàm | Đầu vào → Đầu ra | Công dụng |
| :--- | :--- | :--- | :--- |
| `common/crypto_dh.{h,cpp}` | `generateX25519KeyPair` | `()` → `DhKeyPair` | Sinh cặp khóa public/private X25519. |
| `common/crypto_dh.{h,cpp}` | `deriveSessionKey` | `(my_priv, peer_pub, info)` → `vector<uint8_t>` | Tính shared secret X25519 và dẫn xuất khóa phiên 256-bit bằng HKDF-SHA256. |
| `common/crypto_dh.{h,cpp}` | `clearKeyBuffer` | `vector<uint8_t>&` → `void` | *(Đã cài sẵn)* Xóa sạch vùng nhớ khóa phiên bằng `OPENSSL_cleanse`. |
| `server/e2ee/e2ee_service.{h,cpp}` | `E2eeService` | `Database&` | Lưu/lấy public key người dùng và bảng `e2ee_shares`. |
| `client/e2ee_client.{h,cpp}` | `shareNoteE2ee` | `(token, note_id, recipient)` → `bool` | Trao đổi khóa với người nhận, bọc `note_key`, gửi gói chia sẻ, hủy khóa phiên. |

---

### Phần 4 — Thành viên 4: Kiểm soát thời gian truy cập

**Checklist file cần sửa:**
- [ ] `source/common/share_url.cpp` — Ghép/tách URL tạm thời `<base>/api/v1/shares/<share_id>?exp=<expires_at>#k=<key>`.
- [ ] `source/server/access_control/share_service.cpp` — Sinh `share_id` 128-bit CSPRNG, CRUD `share_links`, atomic `UPDATE` chống race condition `max_views`, lazy cleanup khi hết hạn (`410 Gone`).
- [ ] `source/server/routes/share_routes.cpp` — Thay stub `501` cho 4 endpoint `/api/v1/shares*` (ánh xạ `ShareError` → HTTP `400`/`401`/`403`/`404`/`410`).
- [ ] `source/client/share_client.cpp` — Tạo link (ghép `#k=` cục bộ), liệt kê, thu hồi, mở link (tách `#k=` cục bộ rồi giải mã).
- [ ] `source/client/cli_controller.cpp` *(phối hợp chung)* — Nối lệnh `share`, `shares`, `revoke`, `open-url`.
- [ ] `test/unit/test_part4_access_control.cpp` — Test happy path, hết hạn TTL, hết lượt `max_views`, race condition đa luồng, `require_auth`, thu hồi, cắt `#k=`.

| File | Hàm | Đầu vào → Đầu ra | Công dụng |
| :--- | :--- | :--- | :--- |
| `common/share_url.{h,cpp}` | `buildShareUrlBase` | `(base_url, share_id, exp)` → `string` | Ghép URL công khai gửi lên server (không chứa khóa). |
| `common/share_url.{h,cpp}` | `appendKeyFragment` / `stripFragment` | `(url, key)` / `(url)` → `string` | Gắn `#k=` cục bộ ở client / cắt sạch từ `#` trước khi gửi HTTP. |
| `common/share_url.{h,cpp}` | `parseShareUrl` | `string_view` → `optional<ShareUrlParts>` | Kiểm tra và tách `scheme`, `host`, `port`, `share_id`, `exp`, optional `#k=`. |
| `server/access_control/share_service.{h,cpp}` | `createShare` | `(owner_id, input, now)` → `ShareResult<CreateShareOutput>` | Validate TTL/`max_views`, kiểm tra `note_service_.isOwner()`, sinh `share_id`, lưu `share_links`. |
| `server/access_control/share_service.{h,cpp}` | `listShares` | `owner_id` → `ShareResult<vector<ShareListItem>>` | Liệt kê các liên kết chia sẻ do `owner_id` tạo. |
| `server/access_control/share_service.{h,cpp}` | `accessShare` | `(share_id, auth_ctx, now)` → `ShareResult<AccessShareOutput>` | Kiểm tra `require_auth`, atomic `UPDATE` hạn & lượt xem, trả blob ghi chú hoặc `410 Gone`. |
| `server/access_control/share_service.{h,cpp}` | `revokeShare` / `cleanupExpired` | `(owner_id, share_id)` / `(now)` | Thu hồi link (`REVOKED`) / dọn các bản ghi hết hạn hoặc hết lượt. |
| `client/share_client.{h,cpp}` | `createShareLink` / `openShareUrl` | options / url | Ghép `#k=` cục bộ khi tạo; tách `#k=` và giải mã khi mở URL. |
| `client/share_client.{h,cpp}` | `listShareLinks` / `revokeShareLink` | `(token, ...)` → `ApiResponse` | Gọi `GET /api/v1/shares` và `DELETE /api/v1/shares/:share_id`. |

---

## 4. Hạ tầng dùng chung (đã cài sẵn — hạn chế sửa tự ý)

| File | Thành phần chính | Công dụng |
| :--- | :--- | :--- |
| `common/config.h` | `kApiPrefix`, `kDefaultHost`, `kDefaultPort`, `kMinTtlSeconds`, `kMaxTtlSeconds`, `kAes*`, `kShareIdBytes`, `kJwtSecretMinBytes`, `currentUnixSeconds()` | Hằng số cấu hình chung và hàm lấy giờ UTC. |
| `common/base64url.{h,cpp}` | `base64UrlEncode/Decode`, `base64Encode/Decode` | Encode/decode Base64 chuẩn (JSON) và Base64URL (URL, JWT). |
| `common/crypto_aes_gcm.{h,cpp}` | `generateRandomBytes`, `secureZero` | Sinh byte ngẫu nhiên CSPRNG (`RAND_bytes`) và xóa sạch vùng nhớ nhạy cảm (`OPENSSL_cleanse`). |
| `server/db/database.{h,cpp}` | `Database`, `handle()`, `mutex()`, `exec()`, `initializeSchema()` | Wrapper SQLite RAII, bật `foreign_keys = ON`, tạo 4 bảng (`users`, `notes`, `e2ee_shares`, `share_links`) + 2 index. |
| `server/http/http_types.h` | `HttpRequest` (`getHeaderCaseInsensitive`, `getBearerToken`), `HttpResponse` (`json`, `error`) | Kiểu dữ liệu request/response chuẩn hóa. |
| `server/http/router.{h,cpp}` | `addRoute`, `get/post/put/del`, `dispatch`, `parseQueryString` | Điều phối REST route (ưu tiên route tĩnh trước `:param`). |
| `server/http/http_server.{h,cpp}` | `HttpServer` (`start`, `stop`, `isRunning`) | Máy chủ HTTP bọc `libmicrohttpd`. |
| `client/api_client.{h,cpp}` | `ApiClient` (`get`, `post`, `put`, `del`) | HTTP client bọc `libcurl`; luôn cắt `#fragment` trước khi gửi để giữ Zero-Knowledge. |
| `server/main_server.cpp`, `client/main_client.cpp` | `main()` | Điểm khởi chạy server/client, đã có `GET /api/v1/health`. |
| `test/unit/test_base64url.cpp`, `test_database_and_router.cpp` | Test hạ tầng | Đang **PASS 6/6**. |

---

## 5. Checklist tích hợp, báo cáo & nộp bài

- [ ] Tích hợp end-to-end: `register` → `login` → `upload` → `e2ee-share` / `share` → `open-url` → `revoke` → `delete`.
- [ ] Hoàn thiện [report/main.tex](../report/main.tex) (không chèn mã nguồn, ghi đúng tên & phiên bản compiler/thư viện, có sơ đồ, thách thức & giải pháp, kết quả test 4 nhóm) và biên dịch ra `report/main.pdf` bằng `XeLaTeX`.
- [ ] Đóng gói `<MSSV1-MSSV2-MSSV3-MSSV4>.zip` gồm `project_02_source/`, `project_02_report/`, `project_02_test/`; giải nén ra thư mục mới build & test sạch trước khi nộp.
