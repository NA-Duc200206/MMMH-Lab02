#pragma once
#include <functional>
#include <string>

struct TokenClaims
{
    std::string subject; // tên người dùng
    std::string id;      // jti: mã định danh token, dùng để thu hồi khi đăng xuất
    long long issuedAt = 0;
    long long expiresAt = 0;
};

enum class TokenError
{
    None,
    Malformed,    // sai định dạng
    BadHeader,    // header không phải đúng {"alg":"HS256","typ":"JWT"} (chặn alg=none và đổi thuật toán)
    BadSignature, // chữ ký không khớp
    Expired
};

struct TokenVerifyResult
{
    TokenError error = TokenError::Malformed;
    TokenClaims claims;
    bool ok() const { return error == TokenError::None; }
};

// JWT HS256 (RFC 7519) cài trên HMAC-SHA256 của libsodium.
// Token gồm 3 phần base64url: header.payload.signature, payload có sub, iat, exp, jti.
class TokenService
{
  public:
    using Clock = std::function<long long()>; // giây kể từ epoch

    // secret: ít nhất 32 byte; ttlSeconds: thời gian sống của token
    TokenService(const std::string &secret, long long ttlSeconds = 3600, Clock clock = systemClock);
    ~TokenService();

    // subject chỉ được gồm [A-Za-z0-9_.-], ngược lại ném std::invalid_argument
    std::string issue(const std::string &subject) const;
    TokenVerifyResult verify(const std::string &token) const;

    long long ttlSeconds() const { return ttl_; }
    static long long systemClock();

  private:
    std::string sign(const std::string &signingInput) const;

    std::string key_;
    std::string headerB64_;
    long long ttl_;
    Clock clock_;
};
