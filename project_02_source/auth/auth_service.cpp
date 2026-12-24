// ============================================================================
// File: auth_service.cpp — Phần 1: Xác thực người dùng (Nghiệp vụ cốt lõi)
// Vai trò: Điều phối toàn bộ vòng đời xác thực: đăng ký (kiểm tra chính sách
//          username/password), đăng nhập (chống brute-force & timing attack),
//          kiểm tra Bearer JWT (kèm danh sách thu hồi `jti`) và đăng xuất.
// ============================================================================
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

// ----------------------------------------------------------------------------
// AuthService (constructor)
// - Lưu ý bảo mật: Tính sẵn `dummyHash_` (một lần băm Argon2id giả) để khi người
//                  dùng nhập username không tồn tại, hàm `login` vẫn tốn thời gian
//                  xác minh tương đương, tránh lộ danh sách tài khoản qua độ trễ.
// ----------------------------------------------------------------------------
AuthService::AuthService(UserStore &store, const PasswordHasher &hasher, TokenService &tokens, AuthConfig cfg,
                         Clock clock)
    : store_(store), hasher_(hasher), tokens_(tokens), cfg_(cfg), clock_(std::move(clock)),
      dummyHash_(hasher.hash("mat-khau-gia-de-can-bang-thoi-gian"))
{
}

// Kiểm tra định dạng tên người dùng: dài 3..32 ký tự, chỉ gồm chữ, số, '_', '.', '-'.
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

// Kiểm tra độ mạnh mật khẩu: giới hạn độ dài, có cả chữ và số, không trùng tên và không thuộc danh sách phổ biến.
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

// ----------------------------------------------------------------------------
// registerUser
// - Luồng xử lý: Kiểm tra rỗng -> validate username (3..32 ký tự an toàn) ->
//                validate độ mạnh mật khẩu -> băm Argon2id+pepper -> lưu SQLite.
// - Bảo mật: Không tự đăng nhập ngay; trùng tên khác hoa/thường bị DB chặn.
// ----------------------------------------------------------------------------
AuthResult AuthService::registerUser(const std::string &username, const std::string &password)
{
    if (username.empty() || password.empty())
        return {false, "Tên và mật khẩu không được rỗng.", ""};
    if (std::string err = validateUsername(username); !err.empty())
        return {false, err, ""};
    if (std::string err = validatePassword(username, password); !err.empty())
        return {false, err, ""};

    // Lưu bản băm Argon2id+pepper; UserStore dùng COLLATE NOCASE nên sẽ chặn trùng tên khác hoa/thường.
    const std::string hash = hasher_.hash(password);
    if (store_.createUser(username, hash, clock_()) == UserStore::CreateResult::AlreadyExists)
        return {false, "Tên đã tồn tại.", ""};
    return {true, "Đăng ký thành công.", ""};
}

// ----------------------------------------------------------------------------
// login
// - Các lớp phòng thủ:
//   (1) Chặn mật khẩu vượt `maxPasswordLength` trước khi băm (chống DoS CPU/RAM).
//   (2) Xác minh giả bằng `dummyHash_` nếu user không tồn tại (chống user enumeration).
//   (3) Khóa tạm `lockedUntil` khi nhập sai liên tiếp đạt `maxFailedAttempts`.
//   (4) Trả chung một thông báo lỗi `kBadCredentials` cho cả sai tên và sai mật khẩu.
//   (5) Tự nâng cấp hash (`needsRehash`) nếu tham số Argon2id được tăng cường.
// ----------------------------------------------------------------------------
AuthResult AuthService::login(const std::string &username, const std::string &password)
{
    // Bước 1: Kiểm tra rỗng và chặn mật khẩu quá dài trước khi băm (chống tấn công DoS CPU/RAM).
    if (username.empty() || password.empty())
        return {false, "Tên và mật khẩu không được rỗng.", ""};
    if (password.size() > cfg_.maxPasswordLength)
        return {false, kBadCredentials, ""};

    // Bước 2: Tra cứu tài khoản; nếu không tồn tại vẫn băm giả với dummyHash_ để cân bằng thời gian phản hồi.
    const long long now = clock_();
    auto user = store_.findUser(username);
    if (!user)
    {
        hasher_.verify(dummyHash_, password);
        return {false, kBadCredentials, ""};
    }

    // Bước 3: Kiểm tra tài khoản có đang bị khóa tạm do nhập sai nhiều lần hay không.
    if (user->lockedUntil > now)
        return {false,
                "Tài khoản tạm khóa do nhập sai nhiều lần, thử lại sau " + std::to_string(user->lockedUntil - now) +
                    " giây.",
                ""};

    // Bước 4: Xác minh mật khẩu; nếu sai thì tăng bộ đếm thất bại (tự khóa khi đạt maxFailedAttempts).
    if (!hasher_.verify(user->passwordHash, password))
    {
        store_.registerFailedLogin(user->username, cfg_.maxFailedAttempts, cfg_.lockSeconds, now);
        return {false, kBadCredentials, ""};
    }

    // Bước 5: Reset bộ đếm lỗi, tự động rehash nếu tăng mức chi phí Argon2id, rồi phát hành JWT mới.
    store_.resetFailedLogins(user->username);
    if (hasher_.needsRehash(user->passwordHash))
        store_.updatePasswordHash(user->username, hasher_.hash(password));

    return {true, "Đăng nhập thành công.", tokens_.issue(user->username)};
}

// ----------------------------------------------------------------------------
// verifyToken
// - Cơ chế: Xác thực chữ ký/hạn JWT -> tra danh sách thu hồi `revoked_tokens`
//           theo `jti` -> kiểm tra tài khoản chủ sở hữu còn tồn tại trong DB.
// ----------------------------------------------------------------------------
std::optional<Session> AuthService::verifyToken(const std::string &token)
{
    // Bước 1: Xác thực chữ ký, header và thời hạn exp của JWT.
    TokenVerifyResult r = tokens_.verify(token);
    if (!r.ok())
        return std::nullopt;
    // Bước 2: Chặn token đã đăng xuất thông qua danh sách thu hồi `revoked_tokens`.
    if (store_.isTokenRevoked(r.claims.id))
        return std::nullopt;
    // Bước 3: Đảm bảo tài khoản chủ sở hữu token vẫn tồn tại trong hệ thống.
    if (!store_.findUser(r.claims.subject))
        return std::nullopt;
    return Session{r.claims.subject, r.claims.id, r.claims.expiresAt};
}

// ----------------------------------------------------------------------------
// logout
// - Cơ chế: Đưa `jti` của JWT hợp lệ vào bảng `revoked_tokens` đến thời điểm
//           `expiresAt` và dọn sạch các bản ghi thu hồi đã quá hạn.
// ----------------------------------------------------------------------------
AuthResult AuthService::logout(const std::string &token)
{
    // Bước 1: Xác thực JWT cần thu hồi.
    TokenVerifyResult r = tokens_.verify(token);
    if (!r.ok())
        return {false, "Phiên không hợp lệ hoặc đã hết hạn.", ""};
    // Bước 2: Ghi `jti` vào bảng thu hồi cho tới `expiresAt`, đồng thời dọn các bản ghi hết hạn.
    store_.revokeToken(r.claims.id, r.claims.expiresAt);
    store_.purgeExpiredRevocations(clock_());
    return {true, "Đã đăng xuất.", ""};
}
