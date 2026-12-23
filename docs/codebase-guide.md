# Hướng dẫn Codebase — Lab 02: Ứng dụng Chia sẻ Ghi chú Bảo mật

Tài liệu này giúp 4 thành viên nắm nhanh cách build/chạy dự án, ai phụ trách file nào, và **từng class/hàm đang làm gì** (cái nào đã cài sẵn, cái nào đang là `TODO`).

Xem thêm:
- Kế hoạch tổng thể & hợp đồng API/DB: [project-plan.md](plan/project-plan.md)
- Kế hoạch chi tiết Phần 4: [part4-access-control-plan.md](plan/part4-access-control-plan.md)
- Đề bài gốc: [Lab02.pdf](Lab02.pdf)

---

## 1. Build, chạy và test nhanh

### 1.1 Yêu cầu môi trường
- Trình biên dịch hỗ trợ **C++20** (`g++` hoặc `clang++`) và **CMake >= 3.20**
- Thư viện: `OpenSSL` (`libcrypto`), `libsodium`, `SQLite3`, `nlohmann_json`, `libmicrohttpd`, `libcurl`, `GoogleTest`

### 1.2 Lệnh build & chạy test (từ thư mục gốc)
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### 1.3 Kiểm tra build độc lập `source/` (mô phỏng đóng gói `project_02_source/`)
```bash
cmake -S source -B /tmp/secnote_src_check -DCMAKE_BUILD_TYPE=Debug
cmake --build /tmp/secnote_src_check -j
rm -rf /tmp/secnote_src_check
```

### 1.4 Chạy server & client thử nghiệm
```bash
# Terminal 1: chạy server
./build/source/secnote_server

# Terminal 2: chạy client
./build/source/secnote_client --help
./build/source/secnote_client health
```

### 1.5 Biến môi trường cấu hình
| Biến môi trường | Mặc định | Mục đích |
| :--- | :--- | :--- |
| `SECNOTE_HOST` | `127.0.0.1` | Địa chỉ lắng nghe của server. |
| `SECNOTE_PORT` | `8080` | Cổng lắng nghe của server. |
| `SECNOTE_DB_PATH` | `data/secnote.db` | Đường dẫn file SQLite database. |
| `SECNOTE_STORAGE_DIR` | `storage` | Thư mục lưu blob ciphertext trên đĩa. |
| `SECNOTE_LINK_SECRET` | Sinh ngẫu nhiên CSPRNG | Khóa bí mật HMAC cho Phần 4 (tối thiểu 32 byte). |
| `SECNOTE_AUTH_PEPPER` | *(Phần 1 sẽ đọc)* | Chuỗi pepper phía server ghép vào mật khẩu trước khi băm Argon2id. |
| `SECNOTE_JWT_SECRET` | *(Phần 1 sẽ đọc)* | Khóa bí mật ký/xác thực JWT token (tối thiểu 32 byte). |
| `SECNOTE_SERVER_URL` | `http://127.0.0.1:8080` | URL server mà CLI client kết nối tới. |

> Lưu ý IDE: `CMakeLists.txt` đã bật `CMAKE_EXPORT_COMPILE_COMMANDS ON`. Sau khi chạy `cmake -S . -B build`, nếu editor báo thiếu include thì chạy **Restart Language Server** (hoặc Reload Window).

---

## 2. Bản đồ phân công file theo thành viên

| Nhóm | File được phép chỉnh sửa chính | File test tương ứng |
| :--- | :--- | :--- |
| **Hạ tầng chung** *(hạn chế sửa tự ý — cần báo nhóm)* | `CMakeLists.txt`, `source/CMakeLists.txt`, `source/common/{config,clock,base64url}.*`, `source/server/db/database.*`, `source/server/http/*`, `source/client/api_client.*`, `source/server/main_server.cpp`, `source/client/main_client.cpp` | `test/unit/test_base64url.cpp`, `test/unit/test_database_and_router.cpp` |
| **Phần 1 — Xác thực & Phiên (Auth)** | `source/server/auth/{auth_types,password_hasher,jwt_manager,user_repository,auth_service}.*`, `source/server/routes/auth_routes.*`, `source/client/auth_client.*` (+ nối lệnh `register`/`login`/`logout` vào `source/client/cli_controller.cpp`) | `test/unit/test_part1_auth.cpp` |
| **Phần 2 — Mã hóa Client, Notes & CLI** | `source/common/crypto_aes_gcm.*`, `source/server/notes/*`, `source/server/routes/note_routes.*`, `source/client/note_client.*`, `source/client/cli_controller.*` | `test/unit/test_part2_crypto.cpp` |
| **Phần 3 — Mã hóa đầu-cuối (E2EE)** | `source/common/crypto_dh.*`, `source/server/e2ee/*`, `source/server/routes/e2ee_routes.*`, `source/client/e2ee_client.*` (+ nối lệnh `e2ee-share` vào `cli_controller.cpp`) | `test/unit/test_part3_e2ee.cpp` |
| **Phần 4 — Kiểm soát thời gian truy cập** | `source/common/share_url.*`, `source/server/access_control/*`, `source/server/routes/share_routes.*`, `source/client/share_client.*` (+ nối lệnh `share`/`shares`/`revoke`/`open-url` vào `cli_controller.cpp`) | `test/unit/test_part4_access_control.cpp` |

---

## 3. Chi tiết từng module & chức năng các hàm

Quy ước trạng thái:
- **Sẵn sàng**: Đã cài đặt xong, có thể gọi dùng ngay.
- **Stub / TODO**: Đã có chữ ký hàm & interface để cả nhóm tích hợp; phần thân để thành viên phụ trách tự viết.

### 3.1 `source/common/` — Dùng chung giữa Client & Server

| File | Class / Hàm / Hằng số | Trạng thái | Phụ trách & Lưu ý |
| :--- | :--- | :---: | :--- |
| `common/config.h` | `kApiPrefix`, `kDefaultHost`, `kDefaultPort`, `kMinTtlSeconds`, `kMaxTtlSeconds`, `kDefaultSweepIntervalSeconds`, `kAesKeyBytes`, `kAesGcmIvBytes`, `kAesGcmTagBytes`, `kShareIdBytes`, `kLinkSecretMinBytes` | **Sẵn sàng** | Hằng số cấu hình chung toàn dự án. |
| `common/clock.h` | `IClock::nowUnixSeconds()`, `SystemClock` | **Sẵn sàng** | Trả thời gian UTC (Unix epoch seconds). Inject `IClock` để dễ mock thời gian khi test TTL Phần 4. |
| `common/base64url.{h,cpp}` | `base64UrlEncode`, `base64UrlDecode`, `base64Encode`, `base64Decode` | **Sẵn sàng** | Encode/decode Base64 chuẩn và Base64URL (không padding `=`) để truyền khóa/ciphertext/HMAC. |
| `common/crypto_aes_gcm.{h,cpp}` | `generateRandomBytes(length)` | **Sẵn sàng** | Sinh byte ngẫu nhiên mật mã bằng OpenSSL `RAND_bytes`. |
| `common/crypto_aes_gcm.{h,cpp}` | `secureZero(ptr, length)` | **Sẵn sàng** | Xóa sạch vùng nhớ khóa bằng `OPENSSL_cleanse`. |
| `common/crypto_aes_gcm.{h,cpp}` | `encryptAes256Gcm(plaintext, key, aad)` / `decryptAes256Gcm(encrypted, key, aad)` | **TODO Phần 2** | Cài AES-256-GCM bằng OpenSSL EVP (nonce 12 byte, tag 16 byte, xác thực AAD). |
| `common/crypto_dh.{h,cpp}` | `clearKeyBuffer(key)` | **Sẵn sàng** | Gọi `secureZero` và `clear()` buffer khóa phiên sau khi dùng. |
| `common/crypto_dh.{h,cpp}` | `generateX25519KeyPair()` / `deriveSessionKey(my_priv, peer_pub, info)` | **TODO Phần 3** | Trao đổi khóa X25519 + HKDF-SHA256 tạo khóa phiên duy nhất. |
| `common/share_url.{h,cpp}` | `buildShareUrlBase`, `appendKeyFragment`, `stripFragment`, `parseShareUrl` | **TODO Phần 4** | Tạo/tách URL tạm thời; `stripFragment` cắt `#k=` để khóa không bao giờ gửi lên server. |

---

### 3.2 `source/server/` — Hạ tầng chung

| File | Class / Hàm | Trạng thái | Phụ trách & Lưu ý |
| :--- | :--- | :---: | :--- |
| `server/db/database.{h,cpp}` | `Database(path)`, `handle()`, `mutex()`, `exec(sql)`, `initializeSchema()` | **Sẵn sàng** | Quản lý kết nối SQLite RAII, bật `PRAGMA foreign_keys = ON`, `busy_timeout = 5000`, `WAL` (nếu không phải `:memory:`). `initializeSchema()` tạo đủ 4 bảng `users`, `notes`, `e2ee_shares`, `share_links` và 2 index. |
| `server/http/http_types.h` | `HttpRequest` (`getHeaderCaseInsensitive`, `getBearerToken`), `HttpResponse` (`json`, `error`) | **Sẵn sàng** | Kiểu dữ liệu request/response chuẩn hóa, tách khỏi thư viện HTTP cụ thể. |
| `server/http/router.{h,cpp}` | `HttpRouter` (`addRoute`, `get`, `post`, `put`, `del`, `dispatch`, `parseQueryString`) | **Sẵn sàng** | Điều phối route theo HTTP method & path (hỗ trợ `:param`, ưu tiên route tĩnh trước route có `:param`). |
| `server/http/http_server.{h,cpp}` | `HttpServer` (`start`, `stop`, `isRunning`, `host`, `port`) | **Sẵn sàng** | Bọc `libmicrohttpd`, nhận request và chuyển vào `HttpRouter::dispatch()`. |
| `server/main_server.cpp` | `main()` | **Sẵn sàng** | Đọc biến môi trường, khởi tạo DB/service/sweeper, gắn route + `GET /api/v1/health`, lắng nghe `SIGINT`/`SIGTERM`. |

---

### 3.3 `source/server/` — 4 Phần nghiệp vụ

#### Phần 1: Xác thực & Phiên (`server/auth/`, `server/routes/auth_routes.{h,cpp}`, `client/auth_client.{h,cpp}`)
| File | Class / Hàm | Trạng thái | Phụ trách & Lưu ý |
| :--- | :--- | :---: | :--- |
| `server/auth/auth_types.h` | `AuthContext`, `UserRecord`, `RegisterResult`, `LoginResult`, `IAuthVerifier::verify(req)` | **Sẵn sàng (interface/model)** | Hợp đồng để Phần 2, 3, 4 xác thực `Bearer <jwt>` mà không phụ thuộc cách cài JWT bên trong. |
| `server/auth/password_hasher.{h,cpp}` | `PasswordHasher` (`hashPassword`, `verifyPassword`) | **TODO Phần 1** | Băm và kiểm tra mật khẩu bằng Argon2id + random salt + server pepper (`libsodium`); destructor tự xóa `pepper_`. |
| `server/auth/jwt_manager.{h,cpp}` | `JwtClaims`, `JwtManager` (`issueToken`, `verifyToken`, `revokeToken`, `isRevoked`) | **TODO Phần 1** | Cấp/xác thực JWT (`sub`, `username`, `jti`, `iat`, `exp`), so sánh chữ ký constant-time và quản lý denylist thu hồi phiên; destructor tự xóa `signing_secret_`. |
| `server/auth/user_repository.{h,cpp}` | `UserRepository` (`insertUser`, `findByUsername`, `findById`, `usernameExists`) | **TODO Phần 1** | CRUD SQLite cho bảng `users`. |
| `server/auth/auth_service.{h,cpp}` | `AuthService` (`verify`, `registerUser`, `login`, `logout`) | **TODO Phần 1** | Điều phối `UserRepository`, `PasswordHasher` và `JwtManager`. |
| `server/routes/auth_routes.{h,cpp}` | `registerAuthRoutes(router, auth_service)` | **Stub (501)** | Gắn `POST /api/v1/auth/register`, `/login`, `/logout`. |

#### Phần 2: Ghi chú mã hóa (`server/notes/`, `server/routes/note_routes.{h,cpp}`)
| File | Class / Hàm | Trạng thái | Phụ trách & Lưu ý |
| :--- | :--- | :---: | :--- |
| `server/notes/note_types.h` | `NoteSummary`, `INoteOwnershipChecker` (`noteExists`, `isOwner`, `deleteNoteById`) | **Sẵn sàng (interface)** | Hợp đồng để Phần 4 kiểm tra quyền sở hữu khi tạo link và xóa ghi chú gốc khi bật `auto_delete_note`. |
| `server/notes/note_service.{h,cpp}` | `noteExists`, `isOwner`, `deleteNoteById`, `listNotes` | **TODO Phần 2** | Truy vấn bảng `notes` và xóa blob ciphertext trên đĩa. Bổ sung thêm `uploadNote`/`getNote`. |
| `server/routes/note_routes.{h,cpp}` | `registerNoteRoutes(router, note_service, auth_verifier)` | **Stub (501)** | Gắn `POST/GET /api/v1/notes`, `GET/DELETE /api/v1/notes/:note_id`. |

#### Phần 3: Mã hóa đầu-cuối (`server/e2ee/`, `server/routes/e2ee_routes.{h,cpp}`)
| File | Class / Hàm | Trạng thái | Phụ trách & Lưu ý |
| :--- | :--- | :---: | :--- |
| `server/e2ee/e2ee_service.{h,cpp}` | `E2eeService` | **TODO Phần 3** | Lưu/lấy public key X25519 và relay gói chia sẻ E2EE (`e2ee_shares`). |
| `server/routes/e2ee_routes.{h,cpp}` | `registerE2eeRoutes(router, e2ee_service, auth_verifier)` | **Stub (501)** | Gắn `PUT /api/v1/e2ee/public-key`, `GET /api/v1/e2ee/public-key/:username`, `POST/GET /api/v1/e2ee/shares`, `DELETE /api/v1/e2ee/shares/:e2ee_share_id`. |

#### Phần 4: Kiểm soát thời gian truy cập (`server/access_control/`, `server/routes/share_routes.{h,cpp}`)
| File | Class / Hàm | Trạng thái | Phụ trách & Lưu ý |
| :--- | :--- | :---: | :--- |
| `server/access_control/share_policy.h` | `ShareMode`, `ShareStatus`, `ShareError`, `ShareLinkRecord`, `CreateShareInput/Output`, `ShareMetaOutput`, `AccessShareOutput`, `ShareListItem`, `ShareResult<T>` | **Sẵn sàng (model)** | Định nghĩa kiểu dữ liệu, trạng thái vòng đời (`ACTIVE`/`EXPIRED`/`EXHAUSTED`/`REVOKED`/`PURGED`) và mã lỗi chuẩn. |
| `server/access_control/share_crypto.{h,cpp}` | Constructor/Destructor/Move (`secureZero` xóa secret) | **Sẵn sàng** | Đảm bảo `server_link_secret` >= 32 byte và xóa sạch khỏi RAM khi hủy. |
| `server/access_control/share_crypto.{h,cpp}` | `generateShareId`, `buildCanonicalPayload`, `computeHmacSig`, `verifyHmacSig` | **TODO Phần 4** | Sinh `share_id` 128-bit CSPRNG, ký và xác thực HMAC-SHA256 constant-time (`CRYPTO_memcmp`). |
| `server/access_control/share_repository.{h,cpp}` | `insert`, `findById`, `listByOwner`, `atomicTryConsume`, `markRevoked`, `markPurged`, `findCandidatesForPurge` | **TODO Phần 4** | CRUD SQLite bảng `share_links`; `atomicTryConsume` dùng conditional `UPDATE` nguyên tử chống race condition vượt `max_views`. |
| `server/access_control/share_service.{h,cpp}` | `createShare`, `listShares`, `getShareMeta`, `accessShare`, `revokeShare`, `purgeExpired` | **TODO Phần 4** | Nghiệp vụ kiểm soát truy cập, kiểm tra chữ ký/quyền/thời hạn, lazy cleanup và dọn file ciphertext hết hạn (+ `auto_delete_note`). |
| `server/access_control/expiration_sweeper.{h,cpp}` | `start`, `stop`, `isRunning`, `sweepOnce`, `runLoop` | **TODO Phần 4** | Luồng nền chạy định kỳ dọn dữ liệu hết hạn (`condition_variable` để dừng sạch khi tắt server). |
| `server/routes/share_routes.{h,cpp}` | `registerShareRoutes(router, share_service, auth_verifier)` | **Stub (501)** | Gắn `POST/GET /api/v1/shares`, `GET /api/v1/shares/:share_id/meta`, `GET/DELETE /api/v1/shares/:share_id`. |

---

### 3.4 `source/client/` — Client & CLI

| File | Class / Hàm | Trạng thái | Phụ trách & Lưu ý |
| :--- | :--- | :---: | :--- |
| `client/api_client.{h,cpp}` | `ApiClient` (`get`, `post`, `put`, `del`, `baseUrl`) | **Sẵn sàng** | Bọc `libcurl`, hỗ trợ `Bearer JWT`; luôn cắt `#fragment` trước khi gửi HTTP để giữ Zero-Knowledge. |
| `client/auth_client.{h,cpp}` | `AuthSession`, `AuthClient` (`registerUser`, `login`, `logout`, `saveSession`, `loadSession`, `clearSession`) | **TODO Phần 1** | Gọi API đăng ký/đăng nhập/đăng xuất và lưu/đọc/xóa phiên làm việc cục bộ (`jwt_token`, `kdf_salt`, quyền file `0600`). |
| `client/note_client.{h,cpp}` | `NoteClient::uploadNote` (+ mở rộng list/download/delete) | **TODO Phần 2** | Mã hóa file phía client bằng AES-256-GCM rồi gọi API `/notes`. |
| `client/e2ee_client.{h,cpp}` | `E2eeClient::shareNoteE2ee` (+ mở rộng nhận/giải mã) | **TODO Phần 3** | Lấy public key người nhận, trao đổi khóa X25519, bọc khóa, xóa khóa phiên. |
| `client/share_client.{h,cpp}` | `ShareClient` (`createShareLink`, `listShareLinks`, `revokeShareLink`, `openShareUrl`) | **TODO Phần 4** | Tạo link (sinh `share_key`, ghép `#k=`), liệt kê, thu hồi, mở link (tách `#k=` cục bộ rồi giải mã). |
| `client/cli_controller.{h,cpp}` & `client/main_client.cpp` | `CliController` (`run`, `printUsage`) | **Khung sẵn sàng** | Đã chạy được `--help` và `health`; các lệnh nghiệp vụ đã liệt kê sẵn, in thông báo scaffolded để từng thành viên nối vào. |

---

### 3.5 `test/` — Kiểm thử (GoogleTest)

| File | Mục đích | Trạng thái |
| :--- | :--- | :---: |
| `test/fixtures/sample.txt` | Dữ liệu mẫu UTF-8 tiếng Việt cho test mã hóa/chia sẻ. | **Sẵn sàng** |
| `test/unit/test_base64url.cpp` | Test encode/decode Base64 & Base64URL. | **Sẵn sàng (PASS)** |
| `test/unit/test_database_and_router.cpp` | Test tạo schema 4 bảng + `foreign_keys` và điều phối `HttpRouter`. | **Sẵn sàng (PASS)** |
| `test/unit/test_part1_auth.cpp` | Placeholder test xác thực (đăng ký/đăng nhập/JWT/lỗi). | **Skipped (TODO P1)** |
| `test/unit/test_part2_crypto.cpp` | Placeholder test AES-256-GCM và bảo vệ khóa. | **Skipped (TODO P2)** |
| `test/unit/test_part3_e2ee.cpp` | Placeholder test Diffie-Hellman và hủy khóa phiên. | **Skipped (TODO P3)** |
| `test/unit/test_part4_access_control.cpp` | Placeholder test TC01–TC14 (TTL, `max_views`, race condition, tamper, sweeper). | **Skipped (TODO P4)** |

---

## 4. Quy tắc phối hợp nhóm (tránh conflict)

1. **Tạo branch theo từng phần:** `feat/part1-auth`, `feat/part2-notes`, `feat/part3-e2ee`, `feat/part4-access-control`.
2. **Không tự ý đổi chữ ký trong `.h` dùng chung** (`auth_types.h`, `note_types.h`, `database.cpp`, `config.h`, `clock.h`) nếu chưa thống nhất với cả nhóm.
3. **Mock khi phần khác chưa xong:** ví dụ Phần 4 có thể mock `IAuthVerifier`, `INoteOwnershipChecker` và `IClock` để hoàn thành code & test trước khi ghép Phần 1/2.
4. **Trước khi mở PR:** đảm bảo `cmake --build build -j` không cảnh báo và `ctest --test-dir build --output-on-failure` xanh toàn bộ.
5. **Không commit file sinh ra khi chạy:** DB runtime (`*.db`), thư mục `storage/`, `data/`, `build/`, secret `.env`.
