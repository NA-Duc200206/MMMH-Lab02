#include "server/db/database.h"

#include <stdexcept>
#include <string>

namespace secnote::server {

Database::Database(const std::string& path) {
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

Database::~Database() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

void Database::exec(const std::string& sql) {
    char* errmsg = nullptr;
    const int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        const std::string msg = errmsg ? errmsg : sqlite3_errmsg(db_);
        sqlite3_free(errmsg);
        throw std::runtime_error("SQLite exec failed: " + msg);
    }
}

void Database::initializeSchema() {
    std::lock_guard<std::mutex> lock(mutex_);

    exec(R"SQL(
        CREATE TABLE IF NOT EXISTS users (
            user_id       TEXT PRIMARY KEY,
            username      TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            kdf_salt      BLOB NOT NULL,
            public_key    BLOB,
            created_at    INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS notes (
            note_id         TEXT PRIMARY KEY,
            owner_id        TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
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

        CREATE TABLE IF NOT EXISTS e2ee_shares (
            e2ee_share_id TEXT PRIMARY KEY,
            note_id       TEXT NOT NULL REFERENCES notes(note_id) ON DELETE CASCADE,
            sender_id     TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            recipient_id  TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            ephemeral_pub BLOB NOT NULL,
            wrapped_key   BLOB NOT NULL,
            wrap_iv       BLOB NOT NULL,
            wrap_tag      BLOB NOT NULL,
            status        TEXT NOT NULL DEFAULT 'ACTIVE',
            created_at    INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS share_links (
            share_id              TEXT PRIMARY KEY,
            note_id               TEXT NOT NULL REFERENCES notes(note_id) ON DELETE CASCADE,
            owner_id              TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            share_mode            TEXT NOT NULL CHECK (share_mode IN ('link_key', 'e2ee_dh')),
            share_ciphertext_path TEXT,
            iv                    BLOB,
            auth_tag              BLOB,
            aad                   BLOB,
            expires_at            INTEGER NOT NULL,
            max_views             INTEGER NOT NULL DEFAULT 0 CHECK (max_views >= 0),
            current_views         INTEGER NOT NULL DEFAULT 0 CHECK (current_views >= 0),
            require_auth          INTEGER NOT NULL DEFAULT 0 CHECK (require_auth IN (0, 1)),
            allowed_user_id       TEXT REFERENCES users(user_id) ON DELETE SET NULL,
            auto_delete_note      INTEGER NOT NULL DEFAULT 0 CHECK (auto_delete_note IN (0, 1)),
            hmac_sig              TEXT NOT NULL,
            status                TEXT NOT NULL DEFAULT 'ACTIVE'
                                  CHECK (status IN ('ACTIVE', 'EXPIRED', 'EXHAUSTED', 'REVOKED', 'PURGED')),
            e2ee_wrapped_key      BLOB,
            e2ee_ephemeral_pub    BLOB,
            created_at            INTEGER NOT NULL,
            revoked_at            INTEGER,
            last_accessed_at      INTEGER
        );

        CREATE INDEX IF NOT EXISTS idx_share_links_status_exp
            ON share_links(status, expires_at);

        CREATE INDEX IF NOT EXISTS idx_share_links_owner
            ON share_links(owner_id, created_at DESC);
    )SQL");
}

}  // namespace secnote::server
