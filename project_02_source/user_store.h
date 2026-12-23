#pragma once
#include <optional>
#include <string>

struct sqlite3;

struct UserRecord
{
    long long id = 0;
    std::string username; // đúng chữ hoa/thường lúc đăng ký
    std::string passwordHash;
    long long createdAt = 0;
    int failedAttempts = 0;
    long long lockedUntil = 0; // 0 = không bị khóa
};

// Lưu tài khoản và danh sách token đã thu hồi trong SQLite.
// Mọi truy vấn đều dùng tham số ràng buộc (prepared statement), không ghép chuỗi SQL.
class UserStore
{
  public:
    enum class CreateResult
    {
        Created,
        AlreadyExists
    };

    // dbPath: đường dẫn tệp, hoặc ":memory:" cho test. Ném std::runtime_error nếu lỗi
    explicit UserStore(const std::string &dbPath);
    ~UserStore();
    UserStore(const UserStore &) = delete;
    UserStore &operator=(const UserStore &) = delete;

    // Tên người dùng không phân biệt hoa thường (UNIQUE COLLATE NOCASE)
    CreateResult createUser(const std::string &username, const std::string &passwordHash, long long now);
    std::optional<UserRecord> findUser(const std::string &username);
    void updatePasswordHash(const std::string &username, const std::string &passwordHash);

    // Tăng bộ đếm đăng nhập sai; đủ maxAttempts thì khóa đến now + lockSeconds và đặt lại bộ đếm về 0
    void registerFailedLogin(const std::string &username, int maxAttempts, long long lockSeconds, long long now);
    void resetFailedLogins(const std::string &username);

    void revokeToken(const std::string &jti, long long expiresAt);
    bool isTokenRevoked(const std::string &jti);
    void purgeExpiredRevocations(long long now);

  private:
    void exec(const char *sql);
    sqlite3 *db_ = nullptr;
};
