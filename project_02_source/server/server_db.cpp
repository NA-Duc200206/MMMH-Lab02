// ============================================================================
// File: server_db.cpp — Tầng cơ sở dữ liệu SQLite (Phần 2, Phần 3, Phần 4)
// Vai trò: Quản lý kết nối SQLite an toàn đa luồng, khởi tạo 5 bảng nghiệp vụ
//          (`user_kdf_salts`, `notes`, `e2ee_public_keys`, `e2ee_shares`,
//          `share_links`) và cung cấp các thao tác cho KDF salt & E2EE X25519.
// ============================================================================
#include "server/server_db.h"

#include "common/crypto_utils.h"

#include <cstring>
#include <stdexcept>
#include <string>

namespace secnote::server {

// ----------------------------------------------------------------------------
// ServerDb (constructor)
// - Cấu hình SQLite:
//   * `SQLITE_OPEN_FULLMUTEX`: bảo vệ cấp driver khi nhiều luồng truy cập chung handle.
//   * `PRAGMA foreign_keys = ON`: kích hoạt `ON DELETE CASCADE` khi xóa ghi chú.
//   * `PRAGMA busy_timeout = 5000`: chờ tối đa 5s nếu `UserStore` đang ghi cùng DB.
//   * `PRAGMA journal_mode = WAL`: cho phép đọc/ghi đồng thời (bỏ qua khi `:memory:`).
// ----------------------------------------------------------------------------
ServerDb::ServerDb(const std::string& path) {
    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
    const int rc = sqlite3_open_v2(path.c_str(), &db_, flags, nullptr);
    if (rc != SQLITE_OK) {
        const std::string msg = db_ ? sqlite3_errmsg(db_) : "unknown SQLite open error";
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        throw std::runtime_error("Failed to open SQLite database '" + path + "': " + msg);
    }

    exec("PRAGMA foreign_keys = ON;");
    exec("PRAGMA busy_timeout = 5000;");
    if (path != ":memory:") {
        exec("PRAGMA journal_mode = WAL;");
    }
}

ServerDb::~ServerDb() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

void ServerDb::exec(const std::string& sql) {
    char* errmsg = nullptr;
    const int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        const std::string msg = errmsg ? errmsg : sqlite3_errmsg(db_);
        sqlite3_free(errmsg);
        throw std::runtime_error("SQLite exec failed: " + msg);
    }
}

// Khởi tạo 5 bảng chính và 2 index tối ưu truy vấn lọc link hết hạn / liệt kê theo chủ sở hữu.
void ServerDb::initializeSchema() {
    std::lock_guard<std::mutex> lock(mutex_);

    exec(R"SQL(
        -- Salt Argon2id 16 byte cố định cho từng tài khoản (dẫn xuất Master Key ở client).
        CREATE TABLE IF NOT EXISTS user_kdf_salts (
            username TEXT PRIMARY KEY,
            kdf_salt BLOB NOT NULL
        );

        -- Metadata mã hóa, đường dẫn file ciphertext trên đĩa và wrapped_key của từng ghi chú.
        CREATE TABLE IF NOT EXISTS notes (
            note_id         TEXT PRIMARY KEY,
            owner_username  TEXT NOT NULL,
            encrypted_meta  BLOB NOT NULL,
            ciphertext_path TEXT NOT NULL,
            iv              BLOB NOT NULL,
            auth_tag        BLOB NOT NULL,
            wrapped_key     BLOB NOT NULL,
            key_wrap_iv     BLOB NOT NULL,
            key_wrap_tag    BLOB NOT NULL,
            size_bytes      INTEGER NOT NULL,
            created_at      INTEGER NOT NULL,
            updated_at      INTEGER NOT NULL
        );

        -- Khóa công khai định danh X25519 của từng người dùng cho trao đổi khóa E2EE.
        CREATE TABLE IF NOT EXISTS e2ee_public_keys (
            username   TEXT PRIMARY KEY,
            public_key BLOB NOT NULL,
            updated_at INTEGER NOT NULL
        );

        -- Gói chia sẻ E2EE chứa ephemeral public key và note_key đã bọc bằng session key.
        CREATE TABLE IF NOT EXISTS e2ee_shares (
            e2ee_share_id      TEXT PRIMARY KEY,
            note_id            TEXT NOT NULL REFERENCES notes(note_id) ON DELETE CASCADE,
            sender_username    TEXT NOT NULL,
            recipient_username TEXT NOT NULL,
            ephemeral_pub      BLOB NOT NULL,
            wrapped_key        BLOB NOT NULL,
            wrap_iv            BLOB NOT NULL,
            wrap_tag           BLOB NOT NULL,
            status             TEXT NOT NULL DEFAULT 'ACTIVE',
            created_at         INTEGER NOT NULL
        );

        -- Liên kết chia sẻ tạm thời (TTL, giới hạn lượt xem, yêu cầu đăng nhập, trạng thái).
        CREATE TABLE IF NOT EXISTS share_links (
            share_id         TEXT PRIMARY KEY,
            note_id          TEXT NOT NULL REFERENCES notes(note_id) ON DELETE CASCADE,
            owner_username   TEXT NOT NULL,
            expires_at       INTEGER NOT NULL,
            max_views        INTEGER NOT NULL DEFAULT 0 CHECK (max_views >= 0),
            current_views    INTEGER NOT NULL DEFAULT 0 CHECK (current_views >= 0),
            require_auth     INTEGER NOT NULL DEFAULT 0 CHECK (require_auth IN (0, 1)),
            status           TEXT NOT NULL DEFAULT 'ACTIVE'
                             CHECK (status IN ('ACTIVE', 'EXPIRED', 'EXHAUSTED', 'REVOKED')),
            created_at       INTEGER NOT NULL,
            revoked_at       INTEGER,
            last_accessed_at INTEGER
        );

        -- Index hỗ trợ dọn/kiểm tra link theo trạng thái và thời điểm hết hạn.
        CREATE INDEX IF NOT EXISTS idx_share_links_status_exp
            ON share_links(status, expires_at);

        -- Index hỗ trợ liệt kê nhanh các link chia sẻ của một chủ sở hữu theo thời gian mới nhất.
        CREATE INDEX IF NOT EXISTS idx_share_links_owner
            ON share_links(owner_username, created_at DESC);
    )SQL");
}

// ----------------------------------------------------------------------------
// getOrCreateKdfSalt
// - Cơ chế: `INSERT OR IGNORE` rồi `SELECT` dưới mutex để đảm bảo idempotent
//           (dù gọi đồng thời khi đăng nhập, mỗi user chỉ nhận đúng 1 salt 16B cố định).
// ----------------------------------------------------------------------------
std::vector<std::uint8_t> ServerDb::getOrCreateKdfSalt(const std::string& username) {
    std::lock_guard<std::mutex> lock(mutex_);

    const auto new_salt = crypto::randomBytes(crypto::kKdfSaltBytes);

    sqlite3_stmt* insert_stmt = nullptr;
    if (sqlite3_prepare_v2(
            db_,
            "INSERT OR IGNORE INTO user_kdf_salts (username, kdf_salt) VALUES (?, ?);",
            -1,
            &insert_stmt,
            nullptr) != SQLITE_OK) {
        throw std::runtime_error("Failed to prepare insert user_kdf_salts: " +
                                 std::string(sqlite3_errmsg(db_)));
    }
    sqlite3_bind_text(insert_stmt, 1, username.c_str(), static_cast<int>(username.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_blob(insert_stmt, 2, new_salt.data(), static_cast<int>(new_salt.size()),
                      SQLITE_TRANSIENT);
    const int insert_rc = sqlite3_step(insert_stmt);
    sqlite3_finalize(insert_stmt);
    if (insert_rc != SQLITE_DONE) {
        throw std::runtime_error("Failed to insert user_kdf_salts: " +
                                 std::string(sqlite3_errmsg(db_)));
    }

    sqlite3_stmt* select_stmt = nullptr;
    if (sqlite3_prepare_v2(db_,
                           "SELECT kdf_salt FROM user_kdf_salts WHERE username = ?;",
                           -1,
                           &select_stmt,
                           nullptr) != SQLITE_OK) {
        throw std::runtime_error("Failed to prepare select user_kdf_salts: " +
                                 std::string(sqlite3_errmsg(db_)));
    }
    sqlite3_bind_text(select_stmt, 1, username.c_str(), static_cast<int>(username.size()),
                      SQLITE_TRANSIENT);

    std::vector<std::uint8_t> salt;
    if (sqlite3_step(select_stmt) == SQLITE_ROW) {
        const auto* ptr = static_cast<const std::uint8_t*>(sqlite3_column_blob(select_stmt, 0));
        const int len = sqlite3_column_bytes(select_stmt, 0);
        if (ptr != nullptr && len > 0) {
            salt.assign(ptr, ptr + len);
        }
    }
    sqlite3_finalize(select_stmt);

    if (salt.size() != crypto::kKdfSaltBytes) {
        throw std::runtime_error("Stored KDF salt is missing or invalid length");
    }
    return salt;
}

namespace {

std::vector<std::uint8_t> readBlobColumn(sqlite3_stmt* stmt, int col) {
    const auto* ptr = static_cast<const std::uint8_t*>(sqlite3_column_blob(stmt, col));
    const int len = sqlite3_column_bytes(stmt, col);
    if (ptr == nullptr || len <= 0) return {};
    return std::vector<std::uint8_t>(ptr, ptr + len);
}

std::string readTextColumn(sqlite3_stmt* stmt, int col) {
    const auto* ptr = reinterpret_cast<const char*>(sqlite3_column_text(stmt, col));
    const int len = sqlite3_column_bytes(stmt, col);
    if (ptr == nullptr || len <= 0) return {};
    return std::string(ptr, static_cast<std::size_t>(len));
}

E2eeShareRecord readE2eeShareRow(sqlite3_stmt* stmt) {
    E2eeShareRecord rec;
    rec.e2ee_share_id = readTextColumn(stmt, 0);
    rec.note_id = readTextColumn(stmt, 1);
    rec.sender_username = readTextColumn(stmt, 2);
    rec.recipient_username = readTextColumn(stmt, 3);
    rec.ephemeral_pub = readBlobColumn(stmt, 4);
    rec.wrapped_key = readBlobColumn(stmt, 5);
    rec.wrap_iv = readBlobColumn(stmt, 6);
    rec.wrap_tag = readBlobColumn(stmt, 7);
    rec.status = readTextColumn(stmt, 8);
    rec.created_at = sqlite3_column_int64(stmt, 9);
    return rec;
}

}  // namespace

// Lưu mới hoặc cập nhật khóa công khai X25519 (idempotent khi user đăng nhập lại / đổi thiết bị).
void ServerDb::upsertE2eePublicKey(const std::string& username,
                                   const std::vector<std::uint8_t>& public_key,
                                   std::int64_t now_unix) {
    std::lock_guard<std::mutex> lock(mutex_);
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_,
                           "INSERT INTO e2ee_public_keys (username, public_key, updated_at) "
                           "VALUES (?, ?, ?) "
                           "ON CONFLICT(username) DO UPDATE SET "
                           "public_key = excluded.public_key, updated_at = excluded.updated_at;",
                           -1,
                           &stmt,
                           nullptr) != SQLITE_OK) {
        throw std::runtime_error("Failed to prepare upsert e2ee_public_keys: " +
                                 std::string(sqlite3_errmsg(db_)));
    }
    sqlite3_bind_text(stmt, 1, username.c_str(), static_cast<int>(username.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 2, public_key.data(), static_cast<int>(public_key.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 3, now_unix);
    const int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        throw std::runtime_error("Failed to upsert e2ee_public_keys: " +
                                 std::string(sqlite3_errmsg(db_)));
    }
}

// Truy vấn khóa công khai X25519 của `username`; trả std::nullopt nếu chưa từng đăng ký.
std::optional<std::vector<std::uint8_t>> ServerDb::getE2eePublicKey(
    const std::string& username) const {
    std::lock_guard<std::mutex> lock(mutex_);
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_,
                           "SELECT public_key FROM e2ee_public_keys WHERE username = ?;",
                           -1,
                           &stmt,
                           nullptr) != SQLITE_OK) {
        throw std::runtime_error("Failed to prepare select e2ee_public_keys: " +
                                 std::string(sqlite3_errmsg(db_)));
    }
    sqlite3_bind_text(stmt, 1, username.c_str(), static_cast<int>(username.size()),
                      SQLITE_TRANSIENT);

    std::optional<std::vector<std::uint8_t>> result;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        result = readBlobColumn(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return result;
}

// ----------------------------------------------------------------------------
// createE2eeShare (Phần 3)
// - Cơ chế: Sinh `e2ee_share_id` ngẫu nhiên 96-bit (16 ký tự Base64URL) và lưu
//           `(ephemeral_pub, wrapped_key, wrap_iv, wrap_tag)` với trạng thái `ACTIVE`.
// - Bảo mật: Server chỉ trung chuyển khóa đã bọc bằng X25519+HKDF, không thể đọc.
// ----------------------------------------------------------------------------
std::string ServerDb::createE2eeShare(const std::string& note_id,
                                      const std::string& sender_username,
                                      const std::string& recipient_username,
                                      const std::vector<std::uint8_t>& ephemeral_pub,
                                      const std::vector<std::uint8_t>& wrapped_key,
                                      const std::vector<std::uint8_t>& wrap_iv,
                                      const std::vector<std::uint8_t>& wrap_tag,
                                      std::int64_t now_unix) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string share_id = crypto::toBase64Url(crypto::randomBytes(12));

    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(
            db_,
            "INSERT INTO e2ee_shares "
            "(e2ee_share_id, note_id, sender_username, recipient_username, "
            "ephemeral_pub, wrapped_key, wrap_iv, wrap_tag, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?);",
            -1,
            &stmt,
            nullptr) != SQLITE_OK) {
        throw std::runtime_error("Failed to prepare insert e2ee_shares: " +
                                 std::string(sqlite3_errmsg(db_)));
    }
    sqlite3_bind_text(stmt, 1, share_id.c_str(), static_cast<int>(share_id.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, note_id.c_str(), static_cast<int>(note_id.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, sender_username.c_str(), static_cast<int>(sender_username.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, recipient_username.c_str(),
                      static_cast<int>(recipient_username.size()), SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 5, ephemeral_pub.data(), static_cast<int>(ephemeral_pub.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 6, wrapped_key.data(), static_cast<int>(wrapped_key.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 7, wrap_iv.data(), static_cast<int>(wrap_iv.size()), SQLITE_TRANSIENT);
    sqlite3_bind_blob(stmt, 8, wrap_tag.data(), static_cast<int>(wrap_tag.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 9, now_unix);

    const int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        throw std::runtime_error("Failed to insert e2ee_shares: " +
                                 std::string(sqlite3_errmsg(db_)));
    }
    return share_id;
}

// Liệt kê các chia sẻ E2EE `ACTIVE` của `username` (theo vai trò người gửi hoặc người nhận).
std::vector<E2eeShareRecord> ServerDb::listE2eeSharesForUser(const std::string& username,
                                                             bool as_sender) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const char* sql = as_sender
        ? "SELECT e2ee_share_id, note_id, sender_username, recipient_username, "
          "ephemeral_pub, wrapped_key, wrap_iv, wrap_tag, status, created_at "
          "FROM e2ee_shares WHERE sender_username = ? AND status = 'ACTIVE' "
          "ORDER BY created_at DESC;"
        : "SELECT e2ee_share_id, note_id, sender_username, recipient_username, "
          "ephemeral_pub, wrapped_key, wrap_iv, wrap_tag, status, created_at "
          "FROM e2ee_shares WHERE recipient_username = ? AND status = 'ACTIVE' "
          "ORDER BY created_at DESC;";

    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        throw std::runtime_error("Failed to prepare list e2ee_shares: " +
                                 std::string(sqlite3_errmsg(db_)));
    }
    sqlite3_bind_text(stmt, 1, username.c_str(), static_cast<int>(username.size()),
                      SQLITE_TRANSIENT);

    std::vector<E2eeShareRecord> rows;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        rows.push_back(readE2eeShareRow(stmt));
    }
    sqlite3_finalize(stmt);
    return rows;
}

// Lấy chi tiết một bản ghi chia sẻ E2EE theo `e2ee_share_id` (caller tự kiểm tra quyền truy cập).
std::optional<E2eeShareRecord> ServerDb::getE2eeShareById(
    const std::string& e2ee_share_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(
            db_,
            "SELECT e2ee_share_id, note_id, sender_username, recipient_username, "
            "ephemeral_pub, wrapped_key, wrap_iv, wrap_tag, status, created_at "
            "FROM e2ee_shares WHERE e2ee_share_id = ?;",
            -1,
            &stmt,
            nullptr) != SQLITE_OK) {
        throw std::runtime_error("Failed to prepare get e2ee_shares: " +
                                 std::string(sqlite3_errmsg(db_)));
    }
    sqlite3_bind_text(stmt, 1, e2ee_share_id.c_str(), static_cast<int>(e2ee_share_id.size()),
                      SQLITE_TRANSIENT);

    std::optional<E2eeShareRecord> rec;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        rec = readE2eeShareRow(stmt);
    }
    sqlite3_finalize(stmt);
    return rec;
}

// Thu hồi chia sẻ E2EE: ràng buộc `sender_username` và `status = 'ACTIVE'` ngay trong WHERE.
bool ServerDb::revokeE2eeShare(const std::string& sender_username,
                               const std::string& e2ee_share_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(
            db_,
            "UPDATE e2ee_shares SET status = 'REVOKED' "
            "WHERE e2ee_share_id = ? AND sender_username = ? AND status = 'ACTIVE';",
            -1,
            &stmt,
            nullptr) != SQLITE_OK) {
        throw std::runtime_error("Failed to prepare revoke e2ee_shares: " +
                                 std::string(sqlite3_errmsg(db_)));
    }
    sqlite3_bind_text(stmt, 1, e2ee_share_id.c_str(), static_cast<int>(e2ee_share_id.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, sender_username.c_str(), static_cast<int>(sender_username.size()),
                      SQLITE_TRANSIENT);

    const int rc = sqlite3_step(stmt);
    const int changes = sqlite3_changes(db_);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        throw std::runtime_error("Failed to revoke e2ee_shares: " +
                                 std::string(sqlite3_errmsg(db_)));
    }
    return changes > 0;
}

}  // namespace secnote::server
