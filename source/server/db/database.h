#pragma once

#include <sqlite3.h>

#include <mutex>
#include <string>

namespace secnote::server {

class Database {
public:
    // Mở file SQLite (hoặc ":memory:" khi test) và bật foreign_keys/WAL/busy_timeout.
    explicit Database(const std::string& path);
    ~Database();

    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    Database(Database&&) = delete;
    Database& operator=(Database&&) = delete;

    // Trả con trỏ kết nối sqlite3* để các Repository thực thi prepared statement.
    sqlite3* handle() const { return db_; }
    // Mutex dùng chung để đồng bộ transaction khi nhiều luồng truy cập DB cùng lúc.
    std::mutex& mutex() const { return mutex_; }

    // Tạo đủ 4 bảng (users, notes, e2ee_shares, share_links) và 2 index nếu chưa có.
    void initializeSchema();
    // Chạy nhanh một câu SQL không trả dữ liệu (DDL/PRAGMA); ném exception nếu lỗi.
    void exec(const std::string& sql);

private:
    sqlite3* db_ = nullptr;
    mutable std::mutex mutex_;
};

}  // namespace secnote::server
