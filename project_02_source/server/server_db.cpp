#include "server/server_db.h"

#include "common/crypto_utils.h"

#include <cstring>
#include <stdexcept>
#include <string>

namespace secnote::server {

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

void ServerDb::initializeSchema() {
    std::lock_guard<std::mutex> lock(mutex_);

    exec(R"SQL(
        CREATE TABLE IF NOT EXISTS user_kdf_salts (
            username TEXT PRIMARY KEY,
            kdf_salt BLOB NOT NULL
        );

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

        CREATE TABLE IF NOT EXISTS e2ee_public_keys (
            username   TEXT PRIMARY KEY,
            public_key BLOB NOT NULL,
            updated_at INTEGER NOT NULL
        );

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

        CREATE INDEX IF NOT EXISTS idx_share_links_status_exp
            ON share_links(status, expires_at);

        CREATE INDEX IF NOT EXISTS idx_share_links_owner
            ON share_links(owner_username, created_at DESC);
    )SQL");
}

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

}  // namespace secnote::server
