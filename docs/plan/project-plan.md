# Kế hoạch Tổng thể Dự án — Lab 02: Ứng dụng Chia sẻ Ghi chú Bảo mật

> Tài liệu này tổng hợp kế hoạch kiến trúc, phân công công việc, hợp đồng giao diện (API/DB), lộ trình 3 tuần, kế hoạch kiểm thử và quy chuẩn nộp bài dựa trên đề bài [Lab02.pdf](../Lab02.pdf) và cấu trúc hiện tại của kho mã nguồn.

---

## 1. Tổng quan Dự án & Yêu cầu Đề bài

### 1.1 Mục tiêu

Xây dựng nền tảng **chia sẻ ghi chú bảo mật theo mô hình client-server** (hoạt động trên mạng nội bộ hoặc cùng một máy `localhost`), đảm bảo:

- **Tính bí mật & toàn vẹn (Zero-Knowledge Server):** Dữ liệu gốc (plaintext) và khóa mã hóa ghi chú chỉ tồn tại ở phía client; máy chủ không tiếp cận được nội dung gốc.
- **Xác thực & quản lý phiên:** Chỉ người dùng hợp lệ mới được truy cập các chức năng quản lý và tài nguyên yêu cầu xác thực.
- **Mã hóa đầu-cuối (E2EE):** Cho phép chia sẻ ghi chú trực tiếp giữa người dùng/thiết bị bằng khóa phiên duy nhất sinh từ trao đổi khóa Diffie-Hellman.
- **Kiểm soát truy cập theo thời gian:** Chia sẻ ghi chú qua URL tạm thời với metadata ràng buộc (thời gian hết hạn, số lượt truy cập, yêu cầu xác thực...); máy chủ thực thi quy tắc và tự động xóa dữ liệu hết hạn.
- **Định dạng ghi chú:** Hỗ trợ mọi loại tập tin (`.txt`, `.pdf`, `.docx`, ...), không cần xây dựng trình soạn thảo ghi chú. Chọn **giao diện CLI** để tập trung vào tính đúng đắn mật mã học và thuận tiện kiểm thử tự động.

### 1.2 Quy định nhóm & nộp bài

- **Quy mô nhóm:** Tối đa 4 sinh viên.
- **Thời gian thực hiện:** 3 tuần kể từ lúc đề bài được đăng.
- **Ngôn ngữ cho phép:** C++, Rust hoặc Go (nhóm chốt **C++20** để khớp với `source/main.cpp` và môi trường phát triển hiện có).
- **Cấu trúc file nén nộp bài:** `<MSSV1-MSSV2-MSSV3-MSSV4>.zip` (MSSV sắp xếp theo thứ tự danh sách lớp):
  ```text
  <MSSV1-MSSV2-MSSV3-MSSV4>.zip
  ├── project_02_source/    # Toàn bộ mã nguồn C++ & CMakeLists.txt
  ├── project_02_report/    # File báo cáo định dạng PDF (biên dịch từ report/main.tex)
  └── project_02_test/      # Các tập tin kiểm thử (unit, integration, fixtures)
  ```
- **Lưu ý quan trọng:** Chương trình thực hiện yêu cầu nào không biên dịch được hoặc lỗi sẽ không có điểm phần đó. Báo cáo **không được chèn các đoạn mã nguồn**.

---

## 2. Kiến trúc Tổng thể & Tech Stack

### 2.1 Ngôn ngữ, công cụ & thư viện chuẩn

| Thành phần / Vai trò                       | Công cụ / Thư viện                 | Phiên bản tham khảo (môi trường hiện tại) | Đánh giá chuẩn & Lý do lựa chọn                                                                                                                                      |
| :-------------------------------------------- | :------------------------------------- | :------------------------------------------------ | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Ngôn ngữ & Trình biên dịch               | C++20 (`g++` GCC / `clang++`)      | GCC 16.2.1                                        | Khớp với file khởi tạo `source/main.cpp`; hỗ trợ đầy đủ thư viện mật mã trưởng thành và quản lý bộ nhớ khóa chủ động.                           |
| Hệ thống build                              | CMake                                  | 4.5.1                                             | Chuẩn công nghiệp cho C++, dễ đóng gói & biên dịch sạch trên nhiều máy Linux/WSL/macOS.                                                                        |
| Mật mã đối xứng, KDF, HMAC, E2EE, CSPRNG | OpenSSL (`libcrypto`, `libssl`)    | 4.1.1                                             | Thư viện chuẩn phổ biến, hỗ trợ AES-256-GCM, X25519/ECDH, HKDF-SHA256, HMAC-SHA256, `RAND_bytes`, `CRYPTO_memcmp`, `OPENSSL_cleanse` và tùy chọn TLS/HTTPS. |
| Băm mật khẩu (Password Hashing)            | libsodium (hoặc OpenSSL EVP Argon2id) | libsodium 1.0.22                                  | Cung cấp Argon2id (khuyến nghị hàng đầu của OWASP & PHC) kèm random salt và hỗ trợ pepper phía server.                                                          |
| Lưu trữ dữ liệu phía server              | SQLite3                                | 3.54.1                                            | ACID, nhúng trực tiếp không cần cài DB server rời khi chấm bài; hỗ trợ `UPDATE` có điều kiện nguyên tử để chống race condition.                       |
| Giao tiếp HTTP/HTTPS                         | `libmicrohttpd` (server) + `libcurl` (client) qua `HttpRouter` | libmicrohttpd 1.0.11 / libcurl 8.23.0 | Thư viện chuẩn cài sẵn trên hệ thống, chạy trực tiếp không cần tải thêm; có thể thay backend sang `cpp-httplib` nếu nhóm thống nhất sau. |
| Xử lý JSON & JWT payload                    | `nlohmann/json` (header-only)                                  | 3.12.0                                | Phổ biến, cú pháp an toàn kiểu dữ liệu, ít rủi ro parse lỗi.                                                                           |
| Kiểm thử tự động                         | GoogleTest                                                     | 1.18.0                                | Chuẩn mực cho C++ unit test & integration test.                                                                                        |

> Lưu ý: Trước khi chốt báo cáo mục 2.3, toàn nhóm đối chiếu lại **chính xác phiên bản** thực tế của mọi thư viện và compiler dùng để build bản nộp bài.

### 2.2 Sơ đồ kiến trúc tổng thể (Zero-Knowledge Client-Server)

```mermaid
flowchart LR
    subgraph ClientA["Client A (Chủ sở hữu)"]
        CLI_A["CLI Điều khiển"]
        CRYPTO_A["AES-256-GCM + Master Key"]
        DH_A["Diffie-Hellman (X25519)"]
    end

    subgraph Server["Server (Không giữ Plaintext / Note Key)"]
        HTTP["HTTP/HTTPS API (cpp-httplib)"]
        AUTH["Auth & JWT Middleware"]
        NOTE_SVC["Note Storage Service"]
        E2EE_SVC["E2EE Relay Service"]
        AC_SVC["Access Control & URL Validator"]
        SWEEPER["Background Expiration Sweeper"]
        DB[("SQLite3 DB")]
        FS[("Encrypted Blob Storage")]
    end

    subgraph ClientB["Client B (Người nhận)"]
        CLI_B["CLI Mở URL / Nhận chia sẻ"]
        CRYPTO_B["AES-256-GCM Decrypt"]
        DH_B["Diffie-Hellman (X25519)"]
    end

    CLI_A --> CRYPTO_A
    CLI_A --> DH_A
    CRYPTO_A -->|"TLS / REST + JWT"| HTTP
    DH_A -->|"Public key / Wrapped key"| HTTP

    HTTP --> AUTH
    AUTH --> NOTE_SVC
    AUTH --> E2EE_SVC
    AUTH --> AC_SVC

    NOTE_SVC --> DB
    NOTE_SVC --> FS
    E2EE_SVC --> DB
    AC_SVC --> DB
    AC_SVC --> FS
    SWEEPER --> DB
    SWEEPER --> FS

    HTTP -->|"Ciphertext + Metadata"| CRYPTO_B
    HTTP -->|"Public key / Wrapped key"| DH_B
    CRYPTO_B --> CLI_B
    DH_B --> CLI_B
```

**Nguyên tắc bảo mật cốt lõi:**

- Server chỉ lưu: hash mật khẩu (Argon2id + salt + pepper), ciphertext ghi chú/chia sẻ, IV/nonce, authentication tag, khóa ghi chú đã được bọc (wrapped key) và metadata phân quyền/thời hạn.
- Không truyền plaintext hay khóa giải mã gốc lên server trong body, header hay query string.

---

## 3. Cấu trúc Thư mục Mã nguồn & Quy ước Đóng gói

### 3.1 Cấu trúc thư mục trong repository

```text
MMMH-Lab02/
├── docs/
│   ├── Lab02.pdf
│   └── plan/
│       ├── project-plan.md
│       └── part4-access-control-plan.md
├── source/
│   ├── CMakeLists.txt
│   ├── common/                    # Module dùng chung giữa client & server
│   │   ├── config.h
│   │   ├── base64url.{hpp,cpp}
│   │   ├── crypto_aes_gcm.{hpp,cpp}
│   │   ├── crypto_dh.{hpp,cpp}
│   │   └── share_url.{hpp,cpp}    # (Phần 4) Parser/Builder URL tạm thời
│   ├── server/
│   │   ├── main_server.cpp
│   │   ├── db/                    # Kết nối SQLite & schema migrations
│   │   ├── auth/                  # (Phần 1) Password hash, JWT, middleware
│   │   ├── notes/                 # (Phần 2) Quản lý blob mã hóa của user
│   │   ├── e2ee/                  # (Phần 3) Key bundle & session share relay
│   │   ├── access_control/        # (Phần 4) ShareCrypto, Repo, Service, Sweeper
│   │   └── routes/                # Gắn REST endpoints cho 4 phần
│   └── client/
│       ├── main_client.cpp
│       ├── api_client.{hpp,cpp}
│       ├── auth_client.{h,cpp}    # (Phần 1) Đăng ký, đăng nhập, logout, lưu phiên
│       ├── cli_controller.{hpp,cpp}
│       ├── note_client.{hpp,cpp}
│       ├── e2ee_client.{hpp,cpp}
│       └── share_client.{hpp,cpp} # (Phần 4) Tạo & mở URL chia sẻ tạm thời
├── test/
│   ├── CMakeLists.txt
│   ├── unit/                      # test_auth, test_aes, test_e2ee, test_share_url...
│   ├── integration/               # test_e2e_flows, test_access_control_http...
│   └── fixtures/                  # sample.txt, sample.pdf, sample.docx
├── report/
│   ├── main.tex
│   ├── main.pdf
│   ├── citations.bib
│   └── images/
└── README.md
```

### 3.2 Quy trình đóng gói bài nộp

Trước deadline, viết script (hoặc quy trình thủ công có kiểm chứng) sao chép sạch:

- `source/` → `project_02_source/` (bỏ thư mục `build/`, file tạm, DB runtime, secret `.env`).
- `report/main.pdf` → `project_02_report/main.pdf`.
- `test/` → `project_02_test/`.
- Nén thành `<MSSV1-MSSV2-MSSV3-MSSV4>.zip`, **giải nén sang một thư mục mới**, biên dịch và chạy lại toàn bộ kiểm thử từ đầu.

---

## 4. Phân chia 4 Phần Công việc & Hợp đồng Giao diện

### 4.1 Phân công trách nhiệm

| Phần             | Nội dung chính                                       | Yêu cầu kỹ thuật bắt buộc                                                                                                                                                                                                                                                                          | Đầu ra chính                                                                                                                                       |
| :---------------- | :----------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Phần 1** | Xác thực người dùng & Quản lý phiên            | Đăng ký, đăng nhập; Argon2id + random salt + server pepper; JWT (`sub`, `iat`, `exp`, `jti`), chữ ký HS256 hoặc EdDSA; kiểm tra hết hạn & chữ ký constant-time.                                                                                                                    | Module `server/auth/`, Auth Middleware `verify(req) -> AuthContext`, bộ test xác thực (cả case lỗi).                                         |
| **Phần 2** | Mã hóa phía Client & Giao diện điều khiển (CLI) | AES-256-GCM (nonce 96-bit CSPRNG, auth tag 128-bit, AAD gắn `note_id`/`filename`); mỗi ghi chú dùng 1 `note_key` 256-bit riêng bọc bằng Master Key dẫn xuất từ mật khẩu (HKDF/Argon2id); CLI upload/download/liệt kê/xóa/hủy chia sẻ.                                             | Module `common/crypto_aes_gcm`, `server/notes/`, `client/cli_controller`, `client/note_client`, bộ test mã hóa/giải mã & bảo vệ khóa. |
| **Phần 3** | Mã hóa đầu-cuối (E2EE)                            | Trao đổi khóa Diffie-Hellman (X25519 hoặc ECDH P-256) + HKDF-SHA256 tạo khóa phiên duy nhất cho mỗi lần chia sẻ giữa 2 người dùng/thiết bị; bọc khóa ghi chú/payload; **hủy khóa phiên** (`OPENSSL_cleanse`) ngay sau khi dùng.                                          | Module `common/crypto_dh`, `server/e2ee/`, `client/e2ee_client`, bộ test trao đổi khóa & khóa phiên.                                      |
| **Phần 4** | Kiểm soát thời gian truy cập                       | Tạo & xác thực URL tạm thời từ `note_id`, khóa mã hóa (nằm ở `#fragment`), thời hạn và metadata (số lượt truy cập, yêu cầu xác thực, người nhận cho phép); thực thi quy tắc phía server chống race condition; thu hồi chia sẻ & tự động xóa dữ liệu hết hạn. | Xem chi tiết tại [part4-access-control-plan.md](part4-access-control-plan.md).                                                                       |

### 4.2 Database Schema chung (SQLite3)

Mọi thành viên thống nhất khóa ngoại và kiểu thời gian **Unix epoch seconds (UTC)** cho toàn bộ bảng:

```sql
PRAGMA foreign_keys = ON;

-- Phần 1: Người dùng
CREATE TABLE IF NOT EXISTS users (
    user_id         TEXT PRIMARY KEY,          -- UUID hoặc CSPRNG ID
    username        TEXT UNIQUE NOT NULL,
    password_hash   TEXT NOT NULL,             -- Argon2id (tích hợp salt ngẫu nhiên, server ghép pepper trước khi băm)
    kdf_salt        BLOB NOT NULL,             -- Salt riêng cho client dẫn xuất Master Key (không dùng làm salt mật khẩu server)
    public_key      BLOB,                      -- (Phần 3) Public key định danh X25519
    created_at      INTEGER NOT NULL
);

-- Phần 2: Ghi chú mã hóa của người dùng
CREATE TABLE IF NOT EXISTS notes (
    note_id         TEXT PRIMARY KEY,
    owner_id        TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    encrypted_meta  BLOB NOT NULL,             -- Tên file gốc, kích thước, mime (đã mã hóa phía client)
    ciphertext_path TEXT NOT NULL,             -- Đường dẫn blob mã hóa trên ổ đĩa server
    iv              BLOB NOT NULL,             -- 12 bytes (AES-GCM nonce)
    auth_tag        BLOB NOT NULL,             -- 16 bytes (AES-GCM tag)
    wrapped_key     BLOB NOT NULL,             -- note_key đã bọc bằng Master Key của chủ sở hữu
    key_wrap_iv     BLOB NOT NULL,
    key_wrap_tag    BLOB NOT NULL,
    size_bytes      INTEGER NOT NULL,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

-- Phần 3: Chia sẻ đầu-cuối E2EE (Diffie-Hellman)
CREATE TABLE IF NOT EXISTS e2ee_shares (
    e2ee_share_id   TEXT PRIMARY KEY,
    note_id         TEXT NOT NULL REFERENCES notes(note_id) ON DELETE CASCADE,
    sender_id       TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    recipient_id    TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    ephemeral_pub   BLOB NOT NULL,             -- Ephemeral DH public key cho phiên chia sẻ
    wrapped_key     BLOB NOT NULL,             -- note_key hoặc share_key bọc bằng khóa phiên DH
    wrap_iv         BLOB NOT NULL,
    wrap_tag        BLOB NOT NULL,
    status          TEXT NOT NULL DEFAULT 'ACTIVE', -- ACTIVE | CONSUMED | REVOKED
    created_at      INTEGER NOT NULL
);

-- Phần 4: Liên kết URL tạm thời (Time-sensitive Access Control)
-- DDL đầy đủ & index xem trong docs/plan/part4-access-control-plan.md
CREATE TABLE IF NOT EXISTS share_links (
    share_id              TEXT PRIMARY KEY,
    note_id               TEXT NOT NULL REFERENCES notes(note_id) ON DELETE CASCADE,
    owner_id              TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    share_mode            TEXT NOT NULL,       -- 'link_key' | 'e2ee_dh'
    share_ciphertext_path TEXT,
    iv                    BLOB,
    auth_tag              BLOB,
    aad                   BLOB,
    expires_at            INTEGER NOT NULL,
    max_views             INTEGER NOT NULL DEFAULT 0, -- 0 = không giới hạn
    current_views         INTEGER NOT NULL DEFAULT 0,
    require_auth          INTEGER NOT NULL DEFAULT 0, -- 0 | 1
    allowed_user_id       TEXT REFERENCES users(user_id) ON DELETE SET NULL,
    auto_delete_note      INTEGER NOT NULL DEFAULT 0, -- 0 | 1
    hmac_sig              TEXT NOT NULL,
    status                TEXT NOT NULL DEFAULT 'ACTIVE', -- ACTIVE | EXPIRED | EXHAUSTED | REVOKED | PURGED
    e2ee_wrapped_key      BLOB,
    e2ee_ephemeral_pub    BLOB,
    created_at            INTEGER NOT NULL,
    revoked_at            INTEGER,
    last_accessed_at      INTEGER
);
```

### 4.3 REST API Contract chung

- **Base URL:** `/api/v1`
- **Authorization Header:** `Authorization: Bearer <jwt>`
- **Chuẩn phản hồi lỗi:** JSON `{ "error": { "code": "<MACHINE_CODE>", "message": "<mô tả ngắn gọn>" } }`
- **Chuẩn HTTP Status Codes:**
  - `200 OK`, `201 Created`: Thành công.
  - `400 Bad Request`: Dữ liệu đầu vào / tham số URL không hợp lệ.
  - `401 Unauthorized`: Thiếu hoặc sai JWT / thông tin đăng nhập.
  - `403 Forbidden`: Đã xác thực nhưng không có quyền (không phải chủ sở hữu, sai `allowed_user_id`, sai chữ ký HMAC).
  - `404 Not Found`: Không tìm thấy người dùng, ghi chú hoặc liên kết.
  - `409 Conflict`: Trùng username hoặc xung đột trạng thái tài nguyên.
  - `410 Gone`: Liên kết chia sẻ đã hết hạn, hết lượt truy cập hoặc đã bị thu hồi.
  - `500 Internal Server Error`: Lỗi hệ thống nội bộ (không trả stack trace/secret ra ngoài).

| Nhóm  | Method & Endpoint                         |       Auth       | Mô tả                                                                            | Phụ trách |
| :----- | :---------------------------------------- | :---------------: | :--------------------------------------------------------------------------------- | :---------: |
| Auth   | `POST /api/v1/auth/register`            |      Không      | Đăng ký tài khoản mới, nhận `user_id` & `kdf_salt`.                     |   Phần 1   |
| Auth   | `POST /api/v1/auth/login`               |      Không      | Đăng nhập, trả JWT và `kdf_salt`.                                           |   Phần 1   |
| Auth   | `POST /api/v1/auth/logout`              |        Có        | Thu hồi phiên hiện tại (đưa `jti` vào denylist nếu có).                 |   Phần 1   |
| Notes  | `POST /api/v1/notes`                    |        Có        | Tải lên ghi chú đã mã hóa phía client cùng `wrapped_key`.               |   Phần 2   |
| Notes  | `GET /api/v1/notes`                     |        Có        | Liệt kê ghi chú của người dùng hiện tại.                                  |   Phần 2   |
| Notes  | `GET /api/v1/notes/:note_id`            |        Có        | Tải ciphertext + metadata + `wrapped_key` để client giải mã.                |   Phần 2   |
| Notes  | `DELETE /api/v1/notes/:note_id`         |        Có        | Xóa ghi chú (kéo theo thu hồi/xóa các chia sẻ liên quan).                  |   Phần 2   |
| E2EE   | `PUT /api/v1/e2ee/public-key`           |        Có        | Cập nhật public key định danh X25519 của user.                                |   Phần 3   |
| E2EE   | `GET /api/v1/e2ee/public-key/:username` |        Có        | Lấy public key người nhận để thiết lập Diffie-Hellman.                     |   Phần 3   |
| E2EE   | `POST /api/v1/e2ee/shares`              |        Có        | Gửi gói chia sẻ E2EE (`ephemeral_pub`, `wrapped_key`).                      |   Phần 3   |
| E2EE   | `GET /api/v1/e2ee/shares`               |        Có        | Liệt kê ghi chú được chia sẻ E2EE tới người dùng.                       |   Phần 3   |
| E2EE   | `DELETE /api/v1/e2ee/shares/:id`        |        Có        | Hủy chia sẻ E2EE.                                                                |   Phần 3   |
| Shares | `POST /api/v1/shares`                   |        Có        | Tạo URL tạm thời cho ghi chú.                                                  |   Phần 4   |
| Shares | `GET /api/v1/shares`                    |        Có        | Liệt kê các URL chia sẻ do user hiện tại tạo.                               |   Phần 4   |
| Shares | `GET /api/v1/shares/:share_id/meta`     |    Tùy chọn    | Trả metadata tối thiểu (không tăng lượt xem).                               |   Phần 4   |
| Shares | `GET /api/v1/shares/:share_id`          | Tùy chính sách | Xác thực chữ ký + chính sách + atomic decrement lượt xem, trả ciphertext. |   Phần 4   |
| Shares | `DELETE /api/v1/shares/:share_id`       |        Có        | Thu hồi URL chia sẻ & xóa ngay `share_ciphertext`.                            |   Phần 4   |

---

## 5. Lộ trình Thực hiện (3 Tuần)

```mermaid
flowchart LR
    W1["Tuần 1 (Ngày 1–7): Chốt Contract, Khung CMake & Lõi độc lập"] --> W2["Tuần 2 (Ngày 8–14): Tích hợp 4 phần & CLI hoàn chỉnh"] --> W3["Tuần 3 (Ngày 15–21): Kiểm thử, Báo cáo LaTeX & Đóng gói ZIP"]
```

### Tuần 1 — Nền móng & Phát triển độc lập (Ngày 1–7)

- **Ngày 1–2 (Cả nhóm):** Chốt kiến trúc C++20, phiên bản thư viện, `CMakeLists.txt` gốc, schema SQLite, API contract và quy tắc Git branching/PR.
- **Ngày 3–7 (Song song 4 thành viên, dùng mock cho phần phụ thuộc):**
  - **P1:** Cài đặt Argon2id + salt + pepper, JWT sign/verify, `AuthMiddleware`, unit test auth.
  - **P2:** Cài đặt AES-256-GCM, quản lý `note_key`/Master Key, API `/notes`, khung CLI.
  - **P3:** Cài đặt X25519 + HKDF-SHA256 + cleanup bộ nhớ khóa phiên, API `/e2ee`.
  - **P4:** Cài đặt `share_url`, `share_crypto`, `share_repository` (atomic UPDATE), `share_service`, `expiration_sweeper` và unit test.
- **Mốc kiểm tra cuối Tuần 1:** Toàn bộ nhánh compile xanh với CMake; mỗi module qua unit test riêng.

### Tuần 2 — Tích hợp Liên thông (Ngày 8–14)

- **Ngày 8–10:** Tích hợp **P1 + P2** (đăng ký → đăng nhập → upload/download/giải mã file `.txt`/`.pdf`/`.docx` qua CLI).
- **Ngày 11–12:** Tích hợp **P4 với P1 & P2** (tạo URL tạm thời, kiểm tra `require_auth`, thu hồi từ CLI, tự động dọn file hết hạn).
- **Ngày 13–14:** Tích hợp **P3 với P2 & P4** (chia sẻ E2EE trực tiếp và chế độ `e2ee_dh` trên URL tạm thời).
- **Mốc kiểm tra cuối Tuần 2:** Kịch bản end-to-end đầy đủ chạy thông suốt từ CLI trên cùng một server.

### Tuần 3 — Kiểm thử, Báo cáo & Đóng gói (Ngày 15–21)

- **Ngày 15–17:** Hoàn thiện bộ test trong `test/` (4 nhóm bắt buộc + race condition + tamper test + edge cases); vá mọi lỗi phát hiện được; đo đạc hiệu năng/tối ưu nếu có (phục vụ mục 3.2 báo cáo).
- **Ngày 18–19:** Mỗi thành viên viết phần mình trong [report/main.tex](../../report/main.tex), bổ sung sơ đồ thiết kế & bảng phiên bản thư viện, đảm bảo **không chứa đoạn mã nguồn**; biên dịch bằng XeLaTeX ra `report/main.pdf`.
- **Ngày 20–21:** Chốt bảng đóng góp công việc, đóng gói `<MSSV1-MSSV2-MSSV3-MSSV4>.zip`, **giải nén ở thư mục sạch để build & chạy test kiểm chứng lần cuối** trước khi nộp.

---

## 6. Kế hoạch Kiểm thử & Báo cáo

### 6.1 Ma trận kiểm thử bắt buộc (theo mục 2.1 đề bài)

| Nhóm kiểm thử               | Kịch bản chính                                                                                                                                                                                                                                                       | Phụ trách |
| :----------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------: |
| **Xác thực**           | Đăng ký thành công, trùng username, mật khẩu yếu; đăng nhập đúng/sai mật khẩu; JWT hợp lệ/hết hạn/bị sửa chữ ký; truy cập API riêng tư không có token.                                                                                     |   Phần 1   |
| **Mã hóa / Giải mã** | Mã hóa & giải mã chính xác `.txt`, `.pdf`, `.docx`; kiểm tra ciphertext khác plaintext; sửa 1 bit ciphertext/IV/tag/AAD phải thất bại; xác nhận khóa ghi chú không lưu plaintext trên server.                                                  |   Phần 2   |
| **Giới hạn truy cập** | Tạo & truy cập URL hợp lệ; URL hết hạn TTL trả `410`; hết lượt `max_views` & kiểm thử đồng thời (race condition); URL bị thu hồi; sửa `exp`/`sig`; kiểm tra `require_auth`/`allowed_user_id`; tự động xóa file ciphertext hết hạn. |   Phần 4   |
| **Mã hóa đầu-cuối** | Trao đổi khóa Diffie-Hellman giữa 2 client tạo cùng khóa phiên; 2 phiên chia sẻ khác nhau có khóa phiên khác nhau; giải mã đúng payload chia sẻ; xác nhận hủy khóa phiên sau khi sử dụng.                                                    |   Phần 3   |

### 6.2 Checklist báo cáo (theo mục 2.2 đề bài)

- [ ] **Tổng quan ứng dụng:** Mục tiêu, hướng dẫn biên dịch & chạy từ `project_02_source`, chức năng đã làm, tính năng nâng cao (nếu có).
- [ ] **Thiết kế & kiến trúc:** Kiến trúc tổng thể, mục đích thiết kế Zero-Knowledge, mô tả 4 thành phần chính, bảng **tên + phiên bản chính xác** của compiler/công cụ/thư viện kèm đánh giá mức độ đạt chuẩn.
- [ ] **Sơ đồ thiết kế & luồng hoạt động:** Sơ đồ kiến trúc, sơ đồ xác thực, tải lên/xuống ghi chú, trao đổi khóa E2EE, tạo/xác thực URL tạm thời.
- [ ] **Không chèn mã nguồn** vào báo cáo.
- [ ] **Chi tiết cài đặt & tối ưu hóa:** Kỹ thuật nổi bật, lý do chọn thiết kế, số liệu thực nghiệm nếu có tối ưu.
- [ ] **Thách thức & giải pháp:** Ghi nhận trung thực vấn đề gặp phải (OpenSSL API, đồng bộ giao thức, race condition...) và cách xử lý.
- [ ] **Kiểm thử & cải tiến tương lai:** Phương pháp, công cụ, kết quả thực tế của cả 4 nhóm test, hướng mở rộng.
- [ ] Biên dịch sạch bằng `XeLaTeX` ra `report/main.pdf` và cập nhật bảng đóng góp công việc.

---

## 7. Rủi ro Chung & Phương án Giảm thiểu

| Rủi ro                                                       |  Mức độ  | Phương án giảm thiểu                                                                                                                                                           |
| :------------------------------------------------------------ | :---------: | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Lệch API Contract / Schema DB giữa 4 thành viên           |     Cao     | Chốt ngay trong Ngày 1–2 ở tài liệu này; mọi thay đổi schema/endpoint phải thông báo và review chéo trước khi merge.                                               |
| Lỗi biên dịch do khác phiên bản thư viện/OS           |     Cao     | Dùng `CMakeLists.txt` chuẩn + ghi rõ phiên bản dependencies; test build sạch từ bản giải nén `.zip` trước khi nộp ít nhất 1 ngày.                               |
| Dùng sai mode AES hoặc lộ khóa lên server                |  Rất cao  | Đóng gói crypto trong `source/common/`, review chéo bắt buộc mọi code liên quan khóa/nonce/tag; test xác minh DB/log server không chứa plaintext hay khóa giải mã. |
| Thành viên bị block chờ nhau khi tích hợp               | Trung bình | Mỗi phần viết interface trừu tượng & mock khi phát triển Tuần 1, ưu tiên tích hợp dần từ Ngày 8 thay vì dồn cuối tuần 2.                                        |
| Quên dọn secret hoặc file DB tạm khi đóng gói `.zip` | Trung bình | Không commit secret/DB runtime vào Git; dùng `.gitignore` và kiểm tra danh sách file trong `.zip` trước khi nộp.                                                       |
