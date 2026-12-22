#include "auth_service.h"
#include <algorithm>
#include <cctype>
#include <utility>

namespace
{
const char *const kBadCredentials = "Sai tên hoặc mật khẩu.";

const char *const kCommonPasswords[] = {"password1", "password123", "qwerty123", "abc12345", "iloveyou1",
                                        "admin123",  "welcome1",    "letmein1",  "12345678a", "matkhau123"};

bool isAsciiLetter(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool isDigit(char c)
{
    return c >= '0' && c <= '9';
}

std::string lower(std::string s)
{
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}
} // namespace

AuthService::AuthService(UserStore &store, const PasswordHasher &hasher, TokenService &tokens, AuthConfig cfg,
                         Clock clock)
    : store_(store), hasher_(hasher), tokens_(tokens), cfg_(cfg), clock_(std::move(clock)),
      dummyHash_(hasher.hash("mat-khau-gia-de-can-bang-thoi-gian"))
{
}

std::string AuthService::validateUsername(const std::string &username) const
{
    if (username.empty())
        return "Tên và mật khẩu không được rỗng.";
    bool ok = username.size() >= 3 && username.size() <= 32;
    for (char c : username)
        ok = ok && (isAsciiLetter(c) || isDigit(c) || c == '_' || c == '.' || c == '-');
    if (!ok)
        return "Tên phải dài 3 đến 32 ký tự, chỉ gồm chữ cái, chữ số, '_', '.' và '-'.";
    return "";
}

std::string AuthService::validatePassword(const std::string &username, const std::string &password) const
{
    if (password.empty())
        return "Tên và mật khẩu không được rỗng.";
    if (password.size() < cfg_.minPasswordLength)
        return "Mật khẩu quá yếu: cần ít nhất " + std::to_string(cfg_.minPasswordLength) + " ký tự.";
    if (password.size() > cfg_.maxPasswordLength)
        return "Mật khẩu quá dài (tối đa " + std::to_string(cfg_.maxPasswordLength) + " ký tự).";

    // Byte >= 0x80 là một phần của ký tự UTF-8 (ví dụ chữ có dấu), coi như chữ cái
    bool hasLetter = false, hasDigit = false;
    for (char c : password)
    {
        hasLetter = hasLetter || isAsciiLetter(c) || static_cast<unsigned char>(c) >= 0x80;
        hasDigit = hasDigit || isDigit(c);
    }
    if (!hasLetter || !hasDigit)
        return "Mật khẩu quá yếu: cần có cả chữ cái và chữ số.";

    const std::string lp = lower(password);
    if (lp == lower(username))
        return "Mật khẩu quá yếu: không được trùng với tên.";
    for (const char *common : kCommonPasswords)
        if (lp == common)
            return "Mật khẩu quá yếu: đây là mật khẩu quá phổ biến.";
    return "";
}

AuthResult AuthService::registerUser(const std::string &username, const std::string &password)
{
    if (username.empty() || password.empty())
        return {false, "Tên và mật khẩu không được rỗng.", ""};
    if (std::string err = validateUsername(username); !err.empty())
        return {false, err, ""};
    if (std::string err = validatePassword(username, password); !err.empty())
        return {false, err, ""};

    const std::string hash = hasher_.hash(password);
    if (store_.createUser(username, hash, clock_()) == UserStore::CreateResult::AlreadyExists)
        return {false, "Tên đã tồn tại.", ""};
    return {true, "Đăng ký thành công.", ""};
}

AuthResult AuthService::login(const std::string &username, const std::string &password)
{
    if (username.empty() || password.empty())
        return {false, "Tên và mật khẩu không được rỗng.", ""};
    if (password.size() > cfg_.maxPasswordLength)
        return {false, kBadCredentials, ""};

    const long long now = clock_();
    auto user = store_.findUser(username);
    if (!user)
    {
        // Vẫn tốn một lần băm để không lộ tài khoản nào tồn tại qua thời gian phản hồi
        hasher_.verify(dummyHash_, password);
        return {false, kBadCredentials, ""};
    }

    if (user->lockedUntil > now)
        return {false,
                "Tài khoản tạm khóa do nhập sai nhiều lần, thử lại sau " + std::to_string(user->lockedUntil - now) +
                    " giây.",
                ""};

    if (!hasher_.verify(user->passwordHash, password))
    {
        store_.registerFailedLogin(user->username, cfg_.maxFailedAttempts, cfg_.lockSeconds, now);
        return {false, kBadCredentials, ""};
    }

    store_.resetFailedLogins(user->username);
    if (hasher_.needsRehash(user->passwordHash))
        store_.updatePasswordHash(user->username, hasher_.hash(password));

    return {true, "Đăng nhập thành công.", tokens_.issue(user->username)};
}

std::optional<Session> AuthService::verifyToken(const std::string &token)
{
    TokenVerifyResult r = tokens_.verify(token);
    if (!r.ok())
        return std::nullopt;
    if (store_.isTokenRevoked(r.claims.id))
        return std::nullopt;
    if (!store_.findUser(r.claims.subject))
        return std::nullopt;
    return Session{r.claims.subject, r.claims.id, r.claims.expiresAt};
}

AuthResult AuthService::logout(const std::string &token)
{
    TokenVerifyResult r = tokens_.verify(token);
    if (!r.ok())
        return {false, "Phiên không hợp lệ hoặc đã hết hạn.", ""};
    store_.revokeToken(r.claims.id, r.claims.expiresAt);
    store_.purgeExpiredRevocations(clock_());
    return {true, "Đã đăng xuất.", ""};
}
