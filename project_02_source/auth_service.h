#pragma once
#include "password_hasher.h"
#include "token_service.h"
#include "user_store.h"
#include <functional>
#include <optional>
#include <string>

struct AuthConfig
{
    std::size_t minPasswordLength = 8;
    std::size_t maxPasswordLength = 128; // chặn mật khẩu khổng lồ làm tốn CPU khi băm
    int maxFailedAttempts = 5;           // số lần sai liên tiếp trước khi khóa tạm
    long long lockSeconds = 300;
};

struct AuthResult
{
    bool ok = false;
    std::string message;
    std::string token; // chỉ có giá trị sau khi login thành công
};

struct Session
{
    std::string username;
    std::string tokenId;
    long long expiresAt = 0;
};

// Đăng ký, đăng nhập, quản lý phiên bằng JWT. Không giữ trạng thái "người đang đăng nhập" bên trong:
// nơi gọi giữ token và đưa lại cho verifyToken / logout.
class AuthService
{
  public:
    using Clock = std::function<long long()>;

    AuthService(UserStore &store, const PasswordHasher &hasher, TokenService &tokens, AuthConfig cfg = AuthConfig(),
                Clock clock = TokenService::systemClock);

    AuthResult registerUser(const std::string &username, const std::string &password);
    AuthResult login(const std::string &username, const std::string &password);
    // Trả về phiên nếu token hợp lệ, chưa hết hạn, chưa bị thu hồi và tài khoản còn tồn tại
    std::optional<Session> verifyToken(const std::string &token);
    AuthResult logout(const std::string &token);

    // Trả về chuỗi rỗng nếu hợp lệ, ngược lại là thông báo lỗi
    std::string validateUsername(const std::string &username) const;
    std::string validatePassword(const std::string &username, const std::string &password) const;

  private:
    UserStore &store_;
    const PasswordHasher &hasher_;
    TokenService &tokens_;
    AuthConfig cfg_;
    Clock clock_;
    std::string dummyHash_; // băm giả để thời gian phản hồi của tài khoản không tồn tại giống tài khoản có thật
};
