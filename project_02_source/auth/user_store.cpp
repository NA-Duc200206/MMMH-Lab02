// ============================================================================
// File: user_store.cpp — Phần 1: Lưu trữ SQLite cho tài khoản & token thu hồi
// Vai trò: Quản lý bảng `users` (hash Argon2id, bộ đếm đăng nhập sai, khóa tạm)
//          và bảng `revoked_tokens` (danh sách `jti` đã đăng xuất).
// Bảo mật cốt lõi: 100% truy vấn dùng prepared statement qua lớp RAII `Stmt`
//                  để chống hoàn toàn SQL Injection.
// ============================================================================
#include "user_store.h"
#include <sqlite3.h>
#include <stdexcept>

namespace
{
// Lớp RAII bọc sqlite3_stmt: dùng prepared statement chống SQL injection và tự gọi sqlite3_finalize.
class Stmt
{
  public:
    Stmt(sqlite3 *db, const char *sql) : db_(db)
    {
        if (sqlite3_prepare_v2(db, sql, -1, &s_, nullptr) != SQLITE_OK)
            throw std::runtime_error(std::string("SQLite prepare: ") + sqlite3_errmsg(db));
    }
    ~Stmt() { sqlite3_finalize(s_); }
    Stmt(const Stmt &) = delete;
    Stmt &operator=(const Stmt &) = delete;

    void text(int i, const std::string &v)
    {
        check(sqlite3_bind_text(s_, i, v.c_str(), static_cast<int>(v.size()), SQLITE_TRANSIENT));
    }
    void i64(int i, long long v) { check(sqlite3_bind_int64(s_, i, v)); }
    int step() { return sqlite3_step(s_); }

    std::string colText(int i) const
    {
        const unsigned char *p = sqlite3_column_text(s_, i);
        return p ? std::string(reinterpret_cast<const char *>(p), static_cast<std::size_t>(sqlite3_column_bytes(s_, i)))
                 : std::string();
    }
    long long colI64(int i) const { return sqlite3_column_int64(s_, i); }

    // Chạy câu lệnh không trả dữ liệu, ném lỗi nếu không thành công
    void run()
    {
        int rc = step();
        if (rc != SQLITE_DONE)
            throw std::runtime_error(std::string("SQLite step: ") + sqlite3_errmsg(db_));
    }

  private:
    void check(int rc)
    {
        if (rc != SQLITE_OK)
            throw std::runtime_error(std::string("SQLite bind: ") + sqlite3_errmsg(db_));
    }
    sqlite3 *db_;
    sqlite3_stmt *s_ = nullptr;
};
} // namespace

// ----------------------------------------------------------------------------
// UserStore (constructor)
// - Cấu hình SQLite: `busy_timeout = 5000ms`, `foreign_keys = ON`, `journal_mode = WAL`
//   (cho phép đọc/ghi đồng thời giữa Auth và các bảng nghiệp vụ khác trên cùng file DB).
// - Ràng buộc: `username` dùng `COLLATE NOCASE` để chặn trùng tên khác hoa/thường.
// ----------------------------------------------------------------------------
UserStore::UserStore(const std::string &dbPath)
{
    if (sqlite3_open_v2(dbPath.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK)
    {
        std::string msg = db_ ? sqlite3_errmsg(db_) : "không đủ bộ nhớ";
        sqlite3_close(db_);
        db_ = nullptr;
        throw std::runtime_error("Không mở được cơ sở dữ liệu: " + msg);
    }
    sqlite3_busy_timeout(db_, 5000);
    exec("PRAGMA foreign_keys = ON;");
    exec("PRAGMA journal_mode = WAL;");
    exec("CREATE TABLE IF NOT EXISTS users("
         " id INTEGER PRIMARY KEY AUTOINCREMENT,"
         " username TEXT NOT NULL UNIQUE COLLATE NOCASE,"
         " password_hash TEXT NOT NULL,"
         " created_at INTEGER NOT NULL,"
         " failed_attempts INTEGER NOT NULL DEFAULT 0,"
         " locked_until INTEGER NOT NULL DEFAULT 0);");
    exec("CREATE TABLE IF NOT EXISTS revoked_tokens("
         " jti TEXT PRIMARY KEY,"
         " expires_at INTEGER NOT NULL);");
}

UserStore::~UserStore()
{
    sqlite3_close(db_);
}

void UserStore::exec(const char *sql)
{
    char *err = nullptr;
    if (sqlite3_exec(db_, sql, nullptr, nullptr, &err) != SQLITE_OK)
    {
        std::string msg = err ? err : "lỗi không rõ";
        sqlite3_free(err);
        throw std::runtime_error("SQLite exec: " + msg);
    }
}

UserStore::CreateResult UserStore::createUser(const std::string &username, const std::string &passwordHash,
                                              long long now)
{
    Stmt s(db_, "INSERT INTO users(username, password_hash, created_at) VALUES(?1, ?2, ?3);");
    s.text(1, username);
    s.text(2, passwordHash);
    s.i64(3, now);
    int rc = s.step();
    if (rc == SQLITE_DONE)
        return CreateResult::Created;
    if (rc == SQLITE_CONSTRAINT)
        return CreateResult::AlreadyExists;
    throw std::runtime_error(std::string("SQLite step: ") + sqlite3_errmsg(db_));
}

std::optional<UserRecord> UserStore::findUser(const std::string &username)
{
    Stmt s(db_, "SELECT id, username, password_hash, created_at, failed_attempts, locked_until "
                "FROM users WHERE username = ?1;");
    s.text(1, username);
    int rc = s.step();
    if (rc == SQLITE_DONE)
        return std::nullopt;
    if (rc != SQLITE_ROW)
        throw std::runtime_error(std::string("SQLite step: ") + sqlite3_errmsg(db_));
    UserRecord r;
    r.id = s.colI64(0);
    r.username = s.colText(1);
    r.passwordHash = s.colText(2);
    r.createdAt = s.colI64(3);
    r.failedAttempts = static_cast<int>(s.colI64(4));
    r.lockedUntil = s.colI64(5);
    return r;
}

void UserStore::updatePasswordHash(const std::string &username, const std::string &passwordHash)
{
    Stmt s(db_, "UPDATE users SET password_hash = ?1 WHERE username = ?2;");
    s.text(1, passwordHash);
    s.text(2, username);
    s.run();
}

// Ghi nhận 1 lần đăng nhập sai; tự đặt `locked_until` và reset bộ đếm nếu đạt ngưỡng `maxAttempts`.
void UserStore::registerFailedLogin(const std::string &username, int maxAttempts, long long lockSeconds,
                                    long long now)
{
    // Trong UPDATE, mọi biểu thức vế phải đều đọc giá trị CŨ của dòng nên hai CASE nhất quán với nhau
    Stmt s(db_, "UPDATE users SET"
                " locked_until = CASE WHEN failed_attempts + 1 >= ?1 THEN ?2 ELSE locked_until END,"
                " failed_attempts = CASE WHEN failed_attempts + 1 >= ?1 THEN 0 ELSE failed_attempts + 1 END"
                " WHERE username = ?3;");
    s.i64(1, maxAttempts);
    s.i64(2, now + lockSeconds);
    s.text(3, username);
    s.run();
}

void UserStore::resetFailedLogins(const std::string &username)
{
    Stmt s(db_, "UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE username = ?1;");
    s.text(1, username);
    s.run();
}

void UserStore::revokeToken(const std::string &jti, long long expiresAt)
{
    Stmt s(db_, "INSERT OR IGNORE INTO revoked_tokens(jti, expires_at) VALUES(?1, ?2);");
    s.text(1, jti);
    s.i64(2, expiresAt);
    s.run();
}

bool UserStore::isTokenRevoked(const std::string &jti)
{
    Stmt s(db_, "SELECT 1 FROM revoked_tokens WHERE jti = ?1;");
    s.text(1, jti);
    return s.step() == SQLITE_ROW;
}

void UserStore::purgeExpiredRevocations(long long now)
{
    Stmt s(db_, "DELETE FROM revoked_tokens WHERE expires_at <= ?1;");
    s.i64(1, now);
    s.run();
}
