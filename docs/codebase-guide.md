# Hướng dẫn Codebase — Ứng dụng Chia sẻ Ghi chú Bảo mật (`SecNote`)

Tài liệu này giúp 4 thành viên nắm nhanh: cách build/chạy, ai phụ trách file nào, luồng gọi hàm từ Client → Server → DB, và **đầu vào / đầu ra / công dụng cụ thể của từng hàm**.

Xem thêm:
- Checklist TODO từng thành viên: [TODO.md](TODO.md)
- Kế hoạch tổng thể & hợp đồng API/DB: [project-plan.md](plan/project-plan.md)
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

| Nhóm | File phụ trách chính | File test tương ứng |
| :--- | :--- | :--- |
| **Hạ tầng chung** *(cần báo nhóm trước khi sửa)* | `CMakeLists.txt`, `source/CMakeLists.txt`, `source/common/{config,clock,base64url}.*`, `source/server/db/database.*`, `source/server/http/*`, `source/client/api_client.*`, `source/server/main_server.cpp`, `source/client/main_client.cpp` | `test/unit/test_base64url.cpp`, `test/unit/test_database_and_router.cpp` |
| **Phần 1 — Xác thực & Phiên (Auth)** | `source/server/auth/{auth_types,password_hasher,jwt_manager,user_repository,auth_service}.*`, `source/server/routes/auth_routes.*`, `source/client/auth_client.*` (+ nối lệnh `register`/`login`/`logout` vào `cli_controller.cpp`) | `test/unit/test_part1_auth.cpp` |
| **Phần 2 — Mã hóa Client, Notes & CLI** | `source/common/crypto_aes_gcm.*`, `source/server/notes/*`, `source/server/routes/note_routes.*`, `source/client/note_client.*`, `source/client/cli_controller.*` | `test/unit/test_part2_crypto.cpp` |
| **Phần 3 — Mã hóa đầu-cuối (E2EE)** | `source/common/crypto_dh.*`, `source/server/e2ee/*`, `source/server/routes/e2ee_routes.*`, `source/client/e2ee_client.*` (+ nối lệnh `e2ee-share` vào `cli_controller.cpp`) | `test/unit/test_part3_e2ee.cpp` |
| **Phần 4 — Kiểm soát thời gian truy cập** | `source/common/share_url.*`, `source/server/access_control/*`, `source/server/routes/share_routes.*`, `source/client/share_client.*` (+ nối lệnh `share`/`shares`/`revoke`/`open-url` vào `cli_controller.cpp`) | `test/unit/test_part4_access_control.cpp` |

---

## 3. Chi tiết từng hàm theo từng module

Quy ước trạng thái:
- **Sẵn sàng**: Đã cài đặt xong, gọi dùng ngay được.
- **Interface / Model**: Kiểu dữ liệu hoặc hợp đồng trừu tượng dùng chung giữa các phần.
- **TODO**: Đã khai báo sẵn chữ ký hàm, phần thân để thành viên phụ trách tự cài đặt.

### 3.0 Luồng gọi hàm tổng quát (Call Flow)

```mermaid
flowchart LR
    CLI["CliController::run()"] --> C["*Client (Auth/Note/E2ee/Share)"]
    C --> CRYPTO_C["common/* (AES / DH / ShareUrl / Base64)"]
    C --> API["ApiClient::get/post/put/del()"]
    API -->|"HTTP + Bearer JWT"| SRV["HttpServer (libmicrohttpd)"]
    SRV --> ROUTER["HttpRouter::dispatch()"]
    ROUTER --> ROUTE["register*Routes()"]
    ROUTE --> AUTH["IAuthVerifier::verify()"]
    ROUTE --> SVC["*Service (Auth/Note/E2ee/Share)"]
    SVC --> REPO["*Repository / Database (SQLite)"]
```

- **Phía Client:** nhận lệnh từ người dùng → mã hóa/xử lý cục bộ → gọi API qua `ApiClient` (riêng URL chia sẻ luôn cắt `#k=` trước khi gửi).
- **Phía Server:** `HttpServer` nhận HTTP → `HttpRouter` tìm handler → handler xác thực JWT (nếu cần) → gọi `*Service` xử lý nghiệp vụ → `*Repository` thao tác SQLite.

---

### 3.1 `source/common/` — Tiện ích & mật mã dùng chung

#### `common/config.h` (Hằng số cấu hình — **Sẵn sàng**)
| Hằng số | Giá trị | Ý nghĩa |
| :--- | :--- | :--- |
| `kApiPrefix` | `"/api/v1"` | Tiền tố chung của mọi REST endpoint. |
| `kDefaultHost` / `kDefaultPort` | `"127.0.0.1"` / `8080` | Host và cổng mặc định khi không đặt biến môi trường. |
| `kMinTtlSeconds` / `kMaxTtlSeconds` | `10` / `2592000` (30 ngày) | Khoảng thời gian sống hợp lệ cho URL tạm thời (Phần 4). |
| `kDefaultSweepIntervalSeconds` | `30` | Chu kỳ quét dọn mặc định của `ExpirationSweeper` (Phần 4). |
| `kAesKeyBytes` / `kAesGcmIvBytes` / `kAesGcmTagBytes` | `32` / `12` / `16` | Kích thước chuẩn (byte) cho AES-256-GCM: key 256-bit, nonce 96-bit, tag 128-bit. |
| `kShareIdBytes` | `16` | Kích thước `share_id` ngẫu nhiên CSPRNG (128-bit). |
| `kLinkSecretMinBytes` | `32` | Độ dài tối thiểu của khóa bí mật HMAC phía server (256-bit). |

#### `common/clock.h` — Nguồn thời gian UTC
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `IClock::nowUnixSeconds()` | `()` → `int64_t` | Interface trả thời gian UTC hiện tại (epoch giây). Dùng để inject đồng hồ giả (`FakeClock`) khi viết unit test hết hạn TTL mà không cần `sleep`. | Interface |
| `SystemClock::nowUnixSeconds()` | `()` → `int64_t` | Cài đặt thực tế dùng `std::chrono::system_clock` phía server. | Sẵn sàng |

#### `common/base64url.{h,cpp}` — Mã hóa Base64 / Base64URL
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `base64UrlEncode` | `span<const uint8_t>` → `string` | Mã hóa byte nhị phân sang Base64URL (dùng `-` `_`, không padding `=`) để đặt an toàn trong URL (`share_id`, `sig`, `#k=`, JWT). | Sẵn sàng |
| `base64UrlDecode` | `string_view` → `optional<vector<uint8_t>>` | Giải mã chuỗi Base64URL về byte gốc; trả `nullopt` nếu gặp ký tự sai, có `=` hoặc độ dài/padding bit không hợp lệ. | Sẵn sàng |
| `base64Encode` | `span<const uint8_t>` → `string` | Mã hóa byte nhị phân sang Base64 chuẩn (có `=` padding) để truyền `ciphertext`, `iv`, `auth_tag` trong JSON API. | Sẵn sàng |
| `base64Decode` | `string_view` → `optional<vector<uint8_t>>` | Giải mã Base64 chuẩn về byte gốc; trả `nullopt` nếu dữ liệu JSON truyền lên bị sai định dạng. | Sẵn sàng |

#### `common/crypto_aes_gcm.{h,cpp}` — Tiện ích ngẫu nhiên, xóa RAM & AES-256-GCM
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `generateRandomBytes` | `size_t length` → `vector<uint8_t>` | Sinh `length` byte ngẫu nhiên an toàn mật mã bằng OpenSSL `RAND_bytes` (dùng sinh `note_key`, `share_key`, IV, `share_id`, secret). | Sẵn sàng |
| `secureZero` | `(void* ptr, size_t length)` → `void` | Xóa sạch vùng nhớ nhạy cảm bằng `OPENSSL_cleanse` (tránh bị compiler tối ưu bỏ qua) trước khi giải phóng khóa/mật khẩu. | Sẵn sàng |
| `encryptAes256Gcm` | `(plaintext, key, aad)` → `AesGcmEncrypted` | Mã hóa dữ liệu bằng AES-256-GCM (tự sinh IV 12 byte mới), trả `{ciphertext, iv, auth_tag}` (tag 16 byte). `aad` dùng gắn metadata chống tráo đổi ngữ cảnh. | TODO P2 |
| `decryptAes256Gcm` | `(encrypted, key, aad)` → `vector<uint8_t>` | Xác thực `auth_tag` + `aad` rồi giải mã ciphertext; bắt buộc ném exception nếu sai khóa hoặc dữ liệu bị sửa dù chỉ 1 bit. | TODO P2 |

#### `common/crypto_dh.{h,cpp}` — Trao đổi khóa Diffie-Hellman E2EE
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `clearKeyBuffer` | `vector<uint8_t>& key` → `void` | Gọi `secureZero` lên toàn bộ buffer rồi `clear()` để hủy khóa phiên ngay sau khi sử dụng. | Sẵn sàng |
| `generateX25519KeyPair` | `()` → `DhKeyPair` | Sinh cặp khóa công khai/bí mật X25519 (cho định danh user hoặc khóa tạm thời ephemeral của mỗi phiên chia sẻ). | TODO P3 |
| `deriveSessionKey` | `(my_priv, peer_pub, info)` → `vector<uint8_t>` | Thực hiện X25519 lấy shared secret rồi đưa qua HKDF-SHA256 để dẫn xuất khóa phiên đối xứng 256-bit duy nhất. | TODO P3 |

#### `common/share_url.{h,cpp}` — Xây dựng & tách URL tạm thời Zero-Knowledge
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `buildShareUrlBase` | `(base_url, share_id, expires_at, sig)` → `string` | Ghép phần URL công khai gửi qua mạng: `<base_url>/api/v1/shares/<share_id>?exp=<expires_at>&sig=<sig>`. | TODO P4 |
| `appendKeyFragment` | `(share_url_base, share_key_b64url)` → `string` | Gắn thêm phần `#k=<share_key_b64url>` ở phía client để xuất URL chia sẻ hoàn chỉnh (chế độ `link_key`). | TODO P4 |
| `stripFragment` | `string_view full_url` → `string` | Cắt bỏ toàn bộ phần từ dấu `#` trở đi để đảm bảo khóa giải mã **không bao giờ bị gửi lên server**. | TODO P4 |
| `parseShareUrl` | `string_view full_url` → `optional<ShareUrlParts>` | Kiểm tra định dạng và tách URL thành `{scheme, host, port, share_id, expires_at, sig, share_key_b64url}`. Trả `nullopt` nếu URL sai chuẩn. | TODO P4 |

---

### 3.2 `source/server/` — Hạ tầng Server dùng chung

#### `server/db/database.{h,cpp}` — Wrapper SQLite3
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `Database(path)` | `string path` | Mở file SQLite (hoặc `:memory:` khi test), bật `foreign_keys = ON`, `busy_timeout = 5000`, và `WAL` cho DB file. | Sẵn sàng |
| `handle()` | `()` → `sqlite3*` | Trả con trỏ `sqlite3*` thô để các `*Repository` thực hiện `sqlite3_prepare_v2`. | Sẵn sàng |
| `mutex()` | `()` → `std::mutex&` | Khóa đồng bộ khi nhiều luồng truy cập chung 1 kết nối DB (đặc biệt quan trọng cho `atomicTryConsume` ở Phần 4). | Sẵn sàng |
| `exec(sql)` | `string sql` → `void` | Thực thi nhanh một câu SQL không trả bảng (DDL/PRAGMA); ném `runtime_error` nếu lỗi. | Sẵn sàng |
| `initializeSchema()` | `()` → `void` | Tạo 4 bảng (`users`, `notes`, `e2ee_shares`, `share_links`) và 2 index nếu chưa tồn tại. | Sẵn sàng |

#### `server/http/http_types.h` — Kiểu dữ liệu HTTP nội bộ
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `HttpRequest::getHeaderCaseInsensitive` | `string_view name` → `optional<string>` | Tìm HTTP header không phân biệt hoa/thường (ví dụ `authorization` hay `Authorization`). | Sẵn sàng |
| `HttpRequest::getBearerToken` | `()` → `optional<string>` | Tách chuỗi token `<jwt>` từ header `Authorization: Bearer <jwt>`; trả `nullopt` nếu thiếu hoặc sai tiền tố. | Sẵn sàng |
| `HttpResponse::json` | `(status_code, nlohmann::json)` → `HttpResponse` | Tạo response JSON kèm header `Content-Type: application/json; charset=utf-8`. | Sẵn sàng |
| `HttpResponse::error` | `(status_code, code, message)` → `HttpResponse` | Tạo response lỗi theo chuẩn chung `{"error": {"code": "...", "message": "..."}}`. | Sẵn sàng |

#### `server/http/router.{h,cpp}` — Bộ điều phối REST route
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `addRoute` / `get` / `post` / `put` / `del` | `(pattern, handler)` → `void` | Đăng ký handler cho HTTP method và mẫu đường dẫn (hỗ trợ tham số động dạng `/shares/:share_id`). | Sẵn sàng |
| `dispatch` | `HttpRequest` → `HttpResponse` | Tìm route khớp (ưu tiên route tĩnh trước route `:param`), điền `path_params`/`query_params` rồi gọi handler; trả `404` JSON nếu không khớp. | Sẵn sàng |
| `parseQueryString` | `string_view query` → `unordered_map` | Tách chuỗi query dạng `exp=123&sig=abc` thành bảng key-value. | Sẵn sàng |

#### `server/http/http_server.{h,cpp}` — Máy chủ HTTP (`libmicrohttpd`)
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `HttpServer(host, port, router)` | `(host, port, router)` | Khởi tạo cấu hình server lắng nghe tại `host:port` và gắn bộ định tuyến `router`. | Sẵn sàng |
| `start()` | `()` → `bool` | Bắt đầu lắng nghe kết nối HTTP nền (mỗi kết nối 1 thread); trả `false` nếu bind cổng lỗi. | Sẵn sàng |
| `stop()` | `()` → `void` | Dừng daemon `libmicrohttpd` và giải phóng tài nguyên sạch sẽ (tự gọi lại trong destructor). | Sẵn sàng |
| `isRunning()` / `host()` / `port()` | `()` | Kiểm tra trạng thái chạy và lấy thông tin địa chỉ server. | Sẵn sàng |

---

### 3.3 Phần 1 — Xác thực & Phiên (Server + Client)

#### `server/auth/auth_types.h` (Interface & Model)
| Thành phần | Mô tả cụ thể | Trạng thái |
| :--- | :--- | :---: |
| `AuthContext` | Thông tin người dùng đã xác thực (`user_id`, `username`) truyền cho handler/service. | Model |
| `UserRecord` | Một dòng đầy đủ của bảng `users` (`user_id`, `username`, `password_hash`, `kdf_salt`, `created_at`). | Model |
| `RegisterResult` / `LoginResult` | Kết quả trả về của nghiệp vụ đăng ký (`user_id`, `kdf_salt`) và đăng nhập (`jwt_token`, `user_id`, `kdf_salt`). | Model |
| `IAuthVerifier::verify(req)` | Đọc `req.getBearerToken()`, kiểm tra JWT và trả `optional<AuthContext>`. Phần 2, 3, 4 chỉ phụ thuộc interface này nên dễ mock khi test. | Interface |

#### `server/auth/password_hasher.{h,cpp}` — Băm mật khẩu
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `PasswordHasher(pepper)` | `string pepper` | Lưu pepper phía server (tự gọi `secureZero` khi destructor chạy). | Sẵn sàng |
| `hashPassword` | `string_view password` → `string` | Ghép `password` với `pepper_` rồi băm bằng **Argon2id** (`libsodium` tự sinh random salt và nhúng tham số vào chuỗi output). | TODO P1 |
| `verifyPassword` | `(password, stored_hash)` → `bool` | Ghép `password` với `pepper_` rồi xác minh với `stored_hash` lúc đăng nhập. | TODO P1 |

#### `server/auth/jwt_manager.{h,cpp}` — Quản lý JWT
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `JwtManager(secret, ttl)` | `(signing_secret, ttl_seconds)` | Lưu khóa ký JWT (mặc định hết hạn sau 3600s); tự xóa khóa trong destructor. | Sẵn sàng |
| `issueToken` | `(AuthContext, now_unix)` → `string` | Tạo JWT gồm header + payload (`sub`, `username`, `jti` duy nhất, `iat`, `exp = now + ttl`) và ký HS256/EdDSA. | TODO P1 |
| `verifyToken` | `(token, now_unix)` → `optional<JwtClaims>` | Kiểm tra cấu trúc, chữ ký (constant-time), hạn `exp` và đảm bảo `jti` chưa bị thu hồi; sai ở bất kỳ bước nào đều trả `nullopt`. | TODO P1 |
| `revokeToken` | `string_view jti` → `void` | Đưa `jti` vào danh sách thu hồi (`revoked_jtis_`, có `mutex_`) khi user logout. | TODO P1 |
| `isRevoked` | `string_view jti` → `bool` | Kiểm tra xem `jti` đã bị logout/thu hồi hay chưa. | TODO P1 |

#### `server/auth/user_repository.{h,cpp}` — Truy vấn bảng `users`
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `insertUser` | `UserRecord` → `bool` | Thêm user mới vào bảng `users`; trả `false` nếu lỗi DB hoặc trùng `username`. | TODO P1 |
| `findByUsername` | `string username` → `optional<UserRecord>` | Lấy thông tin user lúc đăng nhập để đối chiếu mật khẩu và trả `kdf_salt`. | TODO P1 |
| `findById` | `string user_id` → `optional<UserRecord>` | Tra cứu user theo khóa chính `user_id`. | TODO P1 |
| `usernameExists` | `string username` → `bool` | Kiểm tra trùng tên đăng nhập trước khi đăng ký tài khoản mới. | TODO P1 |

#### `server/auth/auth_service.{h,cpp}` & `server/routes/auth_routes.{h,cpp}`
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `AuthService::verify` | `HttpRequest` → `optional<AuthContext>` | Gọi `req.getBearerToken()` → `JwtManager::verifyToken()`; dùng làm middleware bảo vệ API của cả 4 phần. | TODO P1 |
| `AuthService::registerUser` | `(username, password)` → `bool` | Điều phối validate input → kiểm tra trùng (`UserRepository`) → băm mật khẩu (`PasswordHasher`) → sinh `kdf_salt` → lưu DB. | TODO P1 |
| `AuthService::login` | `(username, password)` → `optional<string>` | Tìm user → xác thực mật khẩu → gọi `JwtManager::issueToken()` trả về JWT (có thể mở rộng trả `LoginResult` kèm `kdf_salt`). | TODO P1 |
| `AuthService::logout` | `string token` → `void` | Tách `jti` từ token hợp lệ rồi gọi `JwtManager::revokeToken(jti)`. | TODO P1 |
| `registerAuthRoutes` | `(router, auth_service)` → `void` | Gắn 3 endpoint `POST /api/v1/auth/register`, `/login`, `/logout` vào `HttpRouter`. | Stub (501) |

#### `client/auth_client.{h,cpp}` — Gọi API xác thực & lưu phiên phía Client
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `registerUser` | `(username, password, error_out*)` → `bool` | Gọi `POST /api/v1/auth/register` để tạo tài khoản mới. | TODO P1 |
| `login` | `(username, password, error_out*)` → `optional<AuthSession>` | Gọi `POST /api/v1/auth/login`, nhận `jwt_token` + `kdf_salt` đóng gói vào `AuthSession`. | TODO P1 |
| `logout` | `(token, error_out*)` → `bool` | Gọi `POST /api/v1/auth/logout` kèm `Bearer token`. | TODO P1 |
| `saveSession` | `(AuthSession, path)` → `bool` | Lưu phiên làm việc ra file cục bộ (đặt quyền `0600` chỉ chủ sở hữu đọc/ghi) để lệnh CLI khác dùng lại. | TODO P1 |
| `loadSession` | `string path` → `optional<AuthSession>` | Đọc lại `jwt_token` và `kdf_salt` từ file phiên đã lưu. | TODO P1 |
| `clearSession` | `string path` → `bool` | Xóa file phiên cục bộ khi người dùng `logout`. | TODO P1 |

---

### 3.4 Phần 2 — Mã hóa Client, Ghi chú & CLI

#### `server/notes/note_types.h` & `note_service.{h,cpp}`
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `noteExists` | `string note_id` → `bool` | Kiểm tra ghi chú có tồn tại trong bảng `notes` không (Phần 4 gọi khi tạo link). | TODO P2 |
| `isOwner` | `(user_id, note_id)` → `bool` | Kiểm tra `user_id` có phải chủ sở hữu của `note_id` không (chống user khác tạo link trộm cho ghi chú không phải của mình). | TODO P2 |
| `deleteNoteById` | `string note_id` → `bool` | Xóa bản ghi trong `notes` **và** xóa file ciphertext gốc trên ổ đĩa (dùng cho lệnh `delete` và cờ `auto_delete_note` của Phần 4). | TODO P2 |
| `listNotes` | `string owner_id` → `vector<NoteSummary>` | Trả danh sách ghi chú của `owner_id` (thành viên Phần 2 bổ sung thêm hàm upload/get note). | TODO P2 |
| `registerNoteRoutes` | `(router, note_service, auth_verifier)` → `void` | Gắn `POST/GET /api/v1/notes`, `GET/DELETE /api/v1/notes/:note_id`. | Stub (501) |

#### `client/note_client.{h,cpp}` & `client/cli_controller.{h,cpp}`
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `NoteClient::uploadNote` | `(token, file_path)` → `bool` | Đọc file cục bộ → sinh `note_key` riêng → mã hóa AES-256-GCM → bọc `note_key` bằng Master Key → tải ciphertext lên `POST /api/v1/notes` (cần mở rộng thêm `listNotes`, `downloadNote`, `deleteNote`). | TODO P2 |
| `CliController::run` | `vector<string> args` → `int` | Phân tích lệnh dòng lệnh; hiện đã chạy `--help` và `health`, các lệnh nghiệp vụ khác in thông báo scaffolded để 4 phần nối vào. | Khung sẵn |
| `CliController::printUsage` | `()` → `void` | In hướng dẫn đầy đủ cú pháp lệnh CLI của cả 4 phần. | Sẵn sàng |

---

### 3.5 Phần 3 — Mã hóa đầu-cuối (E2EE)

| File / Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `server/e2ee/e2ee_service.{h,cpp}` (`E2eeService`) | `Database& db` | Lớp nghiệp vụ relay E2EE phía server; thành viên Phần 3 bổ sung hàm lưu/lấy public key X25519 (`users.public_key`) và CRUD bảng `e2ee_shares`. | TODO P3 |
| `server/routes/e2ee_routes.h` (`registerE2eeRoutes`) | `(router, e2ee_service, auth_verifier)` → `void` | Gắn 5 endpoint: `PUT /api/v1/e2ee/public-key`, `GET /api/v1/e2ee/public-key/:username`, `POST/GET /api/v1/e2ee/shares`, `DELETE /api/v1/e2ee/shares/:e2ee_share_id`. | Stub (501) |
| `client/e2ee_client.h` (`E2eeClient::shareNoteE2ee`) | `(token, note_id, recipient_username)` → `bool` | Lấy public key người nhận → sinh cặp khóa ephemeral X25519 → dẫn xuất khóa phiên → bọc `note_key` → gọi API gửi → xóa khóa phiên bằng `clearKeyBuffer`. | TODO P3 |

---

### 3.6 Phần 4 — Kiểm soát thời gian truy cập

#### `server/access_control/share_policy.h` (Enum & Model — **Sẵn sàng**)
| Thành phần | Mô tả cụ thể |
| :--- | :--- |
| `ShareMode` (`LinkKey`, `E2eeDh`) | Phân biệt link chia sẻ kèm khóa `#k=` vs link kết hợp trao đổi khóa E2EE (Phần 3). Kèm `toString` / `parseShareMode`. |
| `ShareStatus` (`Active`, `Expired`, `Exhausted`, `Revoked`, `Purged`) | Trạng thái vòng đời của một URL tạm thời từ lúc tạo đến lúc xóa hẳn file ciphertext. Kèm `toString` / `parseShareStatus`. |
| `ShareError` | Mã lỗi nghiệp vụ để `share_routes.cpp` ánh xạ sang HTTP status (`400`, `401`, `403`, `404`, `410 Gone`, `500`). |
| `ShareResult<T>` | Wrapper kết quả `{error, message, value}` với helper `ok()`, `success(v)`, `fail(err, msg)`. |
| `ShareLinkRecord` / `CreateShareInput` / `CreateShareOutput` / `ShareMetaOutput` / `AccessShareOutput` / `ShareListItem` | Các struct dữ liệu giữa tầng HTTP → Service → Repository. |

#### `server/access_control/share_crypto.{h,cpp}` — Định danh & chữ ký URL
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `ShareCrypto(secret)` | `vector<uint8_t> secret` | Kiểm tra `secret.size() >= 32` (nếu nhỏ hơn ném `invalid_argument`); tự gọi `secureZero` xóa secret khỏi RAM khi hủy. | Sẵn sàng |
| `generateShareId()` | `()` → `string` | Sinh `share_id` 128-bit ngẫu nhiên CSPRNG (`RAND_bytes`) rồi mã hóa Base64URL (chống đoán ID). | TODO P4 |
| `buildCanonicalPayload` | `(share_id, note_id, expires_at, max_views, require_auth, allowed_user_id, share_mode)` → `string` | Nối các trường metadata bằng dấu `\|` theo thứ tự cố định làm dữ liệu đầu vào ký HMAC. | TODO P4 |
| `computeHmacSig` | `string_view canonical` → `string` | Tính `HMAC-SHA256(server_link_secret_, canonical)` rồi mã hóa Base64URL để gắn vào `?sig=...`. | TODO P4 |
| `verifyHmacSig` | `(canonical, provided_sig)` → `bool` | Tính lại chữ ký kỳ vọng và so sánh bằng `CRYPTO_memcmp` (constant-time, chống timing attack và sửa đổi tham số URL). | TODO P4 |

#### `server/access_control/share_repository.{h,cpp}` — Truy vấn bảng `share_links`
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `insert` | `ShareLinkRecord` → `bool` | Ghi một liên kết chia sẻ mới vào bảng `share_links`. | TODO P4 |
| `findById` | `string share_id` → `optional<ShareLinkRecord>` | Đọc metadata của liên kết để kiểm tra `hmac_sig`, `require_auth`, `allowed_user_id`, trạng thái. | TODO P4 |
| `listByOwner` | `(owner_id, status_filter, note_id_filter)` → `vector<ShareListItem>` | Liệt kê các link chia sẻ do `owner_id` tạo (có thể lọc theo trạng thái hoặc ghi chú). | TODO P4 |
| `atomicTryConsume` | `(share_id, now_unix, consumed_out&)` → `ConsumeOutcome` | Thực thi **1 câu `UPDATE` có điều kiện nguyên tử** kiểm tra `ACTIVE`, chưa thu hồi, chưa hết hạn, còn lượt và tăng `current_views` (chống race condition khi nhiều request gọi đồng thời vào link `max_views = 1`). | TODO P4 |
| `markRevoked` | `(share_id, owner_id, now_unix)` → `bool` | Đánh dấu link sang `REVOKED` và lưu `revoked_at` (chỉ khi đúng chủ sở hữu `owner_id`). | TODO P4 |
| `markPurged` | `string share_id` → `bool` | Đánh dấu `PURGED` và xóa đường dẫn `share_ciphertext_path = NULL` sau khi đã xóa file vật lý. | TODO P4 |
| `findCandidatesForPurge` | `int64_t now_unix` → `vector<ShareLinkRecord>` | Lấy mọi link cần dọn dẹp (`EXPIRED`/`EXHAUSTED`/`REVOKED` hoặc `ACTIVE` nhưng `expires_at <= now_unix`). | TODO P4 |

#### `server/access_control/share_service.{h,cpp}` — Nghiệp vụ kiểm soát truy cập
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `createShare` | `(owner_id, CreateShareInput)` → `ShareResult<CreateShareOutput>` | Validate TTL/`max_views`, kiểm tra quyền sở hữu qua `INoteOwnershipChecker`, sinh `share_id`, ký HMAC, lưu blob `share_ciphertext` ra đĩa & ghi DB. | TODO P4 |
| `listShares` | `(owner_id, status_filter, note_id_filter)` → `ShareResult<vector<ShareListItem>>` | Trả danh sách link của user (ẩn trường nhạy cảm như `hmac_sig` hay đường dẫn blob). | TODO P4 |
| `getShareMeta` | `(share_id, exp_param, sig_param)` → `ShareResult<ShareMetaOutput>` | Trả thông tin tối thiểu (`share_mode`, `require_auth`, `active`, `expires_at`) **mà không tăng `current_views`**. | TODO P4 |
| `accessShare` | `(share_id, exp_param, sig_param, auth_ctx)` → `ShareResult<AccessShareOutput>` | Kiểm tra `sig` constant-time → kiểm tra `require_auth` & `allowed_user_id` → gọi `atomicTryConsume` → đọc blob (và lazy cleanup nếu hết hạn/hết lượt/bị thu hồi → trả `410 Gone`). | TODO P4 |
| `revokeShare` | `(owner_id, share_id)` → `ShareResult<bool>` | Xác minh đúng chủ sở hữu, đánh dấu thu hồi, xóa ngay file `share_ciphertext` và cập nhật `PURGED`. | TODO P4 |
| `purgeExpired` | `()` → `size_t` | Quét các bản ghi hết hạn/hết lượt/thu hồi, xóa file trên đĩa, gọi `deleteNoteById` nếu `auto_delete_note = 1`; trả số lượng đã dọn. | TODO P4 |

#### `server/access_control/expiration_sweeper.{h,cpp}` — Luồng nền tự dọn dữ liệu
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `start()` | `()` → `void` | Khởi chạy `std::thread` nền chạy lặp `runLoop()` mỗi `interval_` giây. | TODO P4 |
| `stop()` | `()` → `void` | Báo `stop_requested_`, đánh thức `condition_variable` và `join()` thread để tắt server sạch không bị treo. | TODO P4 |
| `isRunning()` | `()` → `bool` | Kiểm tra luồng nền có đang chạy hay không. | Sẵn sàng |
| `sweepOnce()` | `()` → `size_t` | Gọi đồng bộ `service_.purgeExpired()` đúng 1 lần (hữu ích cho unit test kiểm tra cleanup tức thì). | TODO P4 |

#### `server/routes/share_routes.{h,cpp}` & `client/share_client.{h,cpp}`
| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `registerShareRoutes` | `(router, share_service, auth_verifier)` → `void` | Gắn 5 endpoint: `POST /api/v1/shares`, `GET /api/v1/shares`, `GET /api/v1/shares/:share_id/meta`, `GET /api/v1/shares/:share_id`, `DELETE /api/v1/shares/:share_id`. | Stub (501) |
| `ShareClient::createShareLink` | `(token, CreateShareOptions, error_out*)` → `optional<string>` | Sinh `share_key` mới, mã hóa bản sao ghi chú, gọi `POST /api/v1/shares`, ghép `#k=<share_key>` cục bộ thành URL đầy đủ. | TODO P4 |
| `ShareClient::listShareLinks` | `(token, status_filter, note_id_filter)` → `ApiResponse` | Gọi `GET /api/v1/shares` để liệt kê link chia sẻ của người dùng. | TODO P4 |
| `ShareClient::revokeShareLink` | `(token, share_id)` → `ApiResponse` | Gọi `DELETE /api/v1/shares/:share_id` để thu hồi và xóa blob ngay. | TODO P4 |
| `ShareClient::openShareUrl` | `(full_url, output_path, token, error_out*)` → `bool` | Tách `#k=` cục bộ, gọi `GET` bằng URL đã cắt fragment, xác thực GCM tag rồi giải mã ghi ra `output_path`. | TODO P4 |

---

### 3.7 `source/client/api_client.{h,cpp}` — Hạ tầng HTTP Client chung

| Hàm | Đầu vào → Đầu ra | Công dụng cụ thể & Lưu ý | Trạng thái |
| :--- | :--- | :--- | :---: |
| `ApiResponse::transportOk()` | `()` → `bool` | Trả `true` nếu kết nối mạng thành công (không có lỗi từ `libcurl`; vẫn cần tự kiểm tra `status_code` HTTP). | Sẵn sàng |
| `ApiClient(base_url)` / `baseUrl()` | `string base_url` | Lưu URL gốc của server (tự bỏ dấu `/` cuối) và đảm bảo khởi tạo `libcurl` thread-safe. | Sẵn sàng |
| `get` / `del` | `(url_or_path, bearer_token)` → `ApiResponse` | Gửi request HTTP `GET` / `DELETE`, tự gắn header `Authorization: Bearer <jwt>` (nếu có) và luôn cắt `#fragment` trước khi gửi. | Sẵn sàng |
| `post` / `put` | `(url_or_path, json_body, bearer_token)` → `ApiResponse` | Gửi request HTTP `POST` / `PUT` kèm `Content-Type: application/json`, optional `Bearer JWT`, và luôn cắt `#fragment` trước khi gửi. | Sẵn sàng |

---

### 3.8 `test/` — Bộ kiểm thử (GoogleTest)

| File | Mục đích | Trạng thái |
| :--- | :--- | :---: |
| `test/fixtures/sample.txt` | Dữ liệu mẫu UTF-8 tiếng Việt cho test mã hóa/chia sẻ. | Sẵn sàng |
| `test/unit/test_base64url.cpp` | Test encode/decode Base64 & Base64URL. | Sẵn sàng (PASS) |
| `test/unit/test_database_and_router.cpp` | Test tạo schema 4 bảng + `foreign_keys` và điều phối `HttpRouter`. | Sẵn sàng (PASS) |
| `test/unit/test_part1_auth.cpp` | Placeholder test xác thực (đăng ký/đăng nhập/JWT/lỗi). | Skipped (TODO P1) |
| `test/unit/test_part2_crypto.cpp` | Placeholder test AES-256-GCM và bảo vệ khóa. | Skipped (TODO P2) |
| `test/unit/test_part3_e2ee.cpp` | Placeholder test Diffie-Hellman và hủy khóa phiên. | Skipped (TODO P3) |
| `test/unit/test_part4_access_control.cpp` | Placeholder test TC01–TC14 (TTL, `max_views`, race condition, tamper, sweeper). | Skipped (TODO P4) |

---

## 4. Quy tắc phối hợp nhóm (tránh conflict)

1. **Tạo branch theo từng phần:** `feat/part1-auth`, `feat/part2-notes`, `feat/part3-e2ee`, `feat/part4-access-control`.
2. **Không tự ý đổi chữ ký trong `.h` dùng chung** (`auth_types.h`, `note_types.h`, `database.cpp`, `config.h`, `clock.h`) nếu chưa thống nhất với cả nhóm.
3. **Mock khi phần khác chưa xong:** ví dụ Phần 4 có thể mock `IAuthVerifier`, `INoteOwnershipChecker` và `IClock` để hoàn thành code & test trước khi ghép Phần 1/2.
4. **Trước khi mở PR:** đảm bảo `cmake --build build -j` không cảnh báo và `ctest --test-dir build --output-on-failure` xanh toàn bộ.
5. **Không commit file sinh ra khi chạy:** DB runtime (`*.db`), thư mục `storage/`, `data/`, `build/`, secret `.env`.
