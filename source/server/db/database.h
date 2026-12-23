#pragma once

#include <sqlite3.h>

#include <mutex>
#include <string>

namespace secnote::server {

class Database {
public:
    explicit Database(const std::string& path);
    ~Database();

    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    Database(Database&&) = delete;
    Database& operator=(Database&&) = delete;

    sqlite3* handle() const { return db_; }
    std::mutex& mutex() const { return mutex_; }

    void initializeSchema();
    void exec(const std::string& sql);

private:
    sqlite3* db_ = nullptr;
    mutable std::mutex mutex_;
};

}  // namespace secnote::server
