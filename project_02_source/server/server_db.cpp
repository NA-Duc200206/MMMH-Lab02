#include "server/server_db.h"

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

}  // namespace secnote::server
