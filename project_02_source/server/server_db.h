#pragma once

#include <sqlite3.h>

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace secnote::server {

// Quản lý kết nối SQLite cho các bảng nghiệp vụ (user_kdf_salts, notes, e2ee_public_keys, e2ee_shares, share_links).
// Dùng chung file DB (ví dụ data/notes.db) nhưng KHÔNG đụng bảng `users` / `revoked_tokens` của UserStore.
class ServerDb {
public:
    explicit ServerDb(const std::string& path);
    ~ServerDb();

    ServerDb(const ServerDb&) = delete;
    ServerDb& operator=(const ServerDb&) = delete;

    sqlite3* handle() const { return db_; }
    std::mutex& mutex() const { return mutex_; }

    void initializeSchema();
    void exec(const std::string& sql);

    // Lấy salt Argon2id 16-byte cố định cho user (tự tạo nếu chưa có) để client dẫn xuất Master Key.
    std::vector<std::uint8_t> getOrCreateKdfSalt(const std::string& username);

private:
    sqlite3* db_ = nullptr;
    mutable std::mutex mutex_;
};

}  // namespace secnote::server
