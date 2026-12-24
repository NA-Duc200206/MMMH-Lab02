// ============================================================================
// File: token_service.cpp — Phần 1: Xác thực người dùng (Phiên đăng nhập JWT HS256)
// Vai trò: Phát hành và xác thực JWT HS256 (`header.payload.signature`) tự cài đặt
//          nghiêm ngặt trên libsodium (HMAC-SHA256 + Base64URL không padding).
// Bảo mật cốt lõi: Cố định header chặn `alg:none`, so sánh chữ ký constant-time
//                  bằng `sodium_memcmp`, và gắn `jti` 128-bit để thu hồi từng phiên.
// ============================================================================
#include "token_service.h"
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <sodium.h>
#include <stdexcept>
#include <utility>

namespace
{
constexpr int kB64 = sodium_base64_VARIANT_URLSAFE_NO_PADDING;
constexpr const char *kHeaderJson = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
constexpr std::size_t kMaxTokenSize = 4096;

std::string b64Encode(const unsigned char *data, std::size_t n)
{
    std::string out(sodium_base64_ENCODED_LEN(n, kB64), '\0');
    sodium_bin2base64(&out[0], out.size(), data, n, kB64);
    out.resize(std::strlen(out.c_str()));
    return out;
}

std::string b64Encode(const std::string &s)
{
    return b64Encode(reinterpret_cast<const unsigned char *>(s.data()), s.size());
}

// Giải mã nghiêm ngặt: ký tự lạ hoặc phần thừa đều bị từ chối
bool b64Decode(const std::string &s, std::string &out)
{
    std::string buf(s.size(), '\0');
    std::size_t len = 0;
    const char *end = nullptr;
    if (sodium_base642bin(reinterpret_cast<unsigned char *>(&buf[0]), buf.size(), s.data(), s.size(), nullptr, &len,
                          &end, kB64) != 0)
        return false;
    if (end != s.data() + s.size())
        return false;
    buf.resize(len);
    out = buf;
    return true;
}

bool validSubject(const std::string &s)
{
    if (s.empty() || s.size() > 64)
        return false;
    for (char c : s)
    {
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' ||
                  c == '-';
        if (!ok)
            return false;
    }
    return true;
}

// Chỉ gọi trên payload đã qua kiểm tra chữ ký, định dạng do chính server sinh ra
bool findString(const std::string &json, const std::string &key, std::string &out)
{
    const std::string pat = "\"" + key + "\":\"";
    auto p = json.find(pat);
    if (p == std::string::npos)
        return false;
    p += pat.size();
    auto q = json.find('"', p);
    if (q == std::string::npos)
        return false;
    out = json.substr(p, q - p);
    return !out.empty();
}

bool findInt(const std::string &json, const std::string &key, long long &out)
{
    const std::string pat = "\"" + key + "\":";
    auto p = json.find(pat);
    if (p == std::string::npos)
        return false;
    p += pat.size();
    if (p >= json.size() || json[p] < '0' || json[p] > '9')
        return false;
    char *end = nullptr;
    out = std::strtoll(json.c_str() + p, &end, 10);
    return end != json.c_str() + p;
}
} // namespace

long long TokenService::systemClock()
{
    return static_cast<long long>(std::time(nullptr));
}

// ----------------------------------------------------------------------------
// TokenService (constructor)
// - Đầu vào: `secret` (>= 32 byte), thời gian sống `ttlSeconds` (> 0), hàm `clock`.
// - Cơ chế: Băm `secret` qua BLAKE2b thành khóa ký HS256 32B và mã hóa sẵn `headerB64_`.
// ----------------------------------------------------------------------------
TokenService::TokenService(const std::string &secret, long long ttlSeconds, Clock clock)
    : ttl_(ttlSeconds), clock_(std::move(clock))
{
    if (sodium_init() < 0)
        throw std::runtime_error("Không khởi tạo được libsodium");
    if (secret.size() < 32)
        throw std::invalid_argument("Khóa ký token phải dài ít nhất 32 byte");
    if (ttlSeconds <= 0)
        throw std::invalid_argument("Thời gian sống của token phải dương");

    key_.resize(crypto_auth_hmacsha256_KEYBYTES);
    crypto_generichash(reinterpret_cast<unsigned char *>(&key_[0]), key_.size(),
                       reinterpret_cast<const unsigned char *>(secret.data()), secret.size(), nullptr, 0);
    headerB64_ = b64Encode(std::string(kHeaderJson));
}

// Xóa sạch khóa ký HMAC khỏi RAM khi hủy đối tượng.
TokenService::~TokenService()
{
    if (!key_.empty())
        sodium_memzero(&key_[0], key_.size());
}

// Ký HMAC-SHA256 lên chuỗi `Base64URL(header).Base64URL(payload)`.
std::string TokenService::sign(const std::string &signingInput) const
{
    unsigned char mac[crypto_auth_hmacsha256_BYTES];
    crypto_auth_hmacsha256(mac, reinterpret_cast<const unsigned char *>(signingInput.data()), signingInput.size(),
                           reinterpret_cast<const unsigned char *>(key_.data()));
    return std::string(reinterpret_cast<char *>(mac), sizeof mac);
}

// ----------------------------------------------------------------------------
// issue
// - Cơ chế: Sinh `jti` ngẫu nhiên 128-bit, dựng payload JSON (`sub`, `iat`, `exp`, `jti`)
//           và ký HS256 tạo chuỗi JWT `header.payload.signature`.
// - Bảo mật: `jti` đảm bảo mỗi phiên đăng nhập có mã định danh duy nhất để thu hồi khi logout.
// ----------------------------------------------------------------------------
std::string TokenService::issue(const std::string &subject) const
{
    // Bước 1: Kiểm tra ký tự hợp lệ của `subject` (tránh chèn ký tự phá vỡ JSON payload).
    if (!validSubject(subject))
        throw std::invalid_argument("Tên người dùng chứa ký tự không hợp lệ cho token");

    // Bước 2: Sinh định danh phiên `jti` ngẫu nhiên 128-bit bằng CSPRNG để thu hồi riêng từng token.
    unsigned char rnd[16];
    randombytes_buf(rnd, sizeof rnd);
    char jti[sizeof rnd * 2 + 1];
    sodium_bin2hex(jti, sizeof jti, rnd, sizeof rnd);

    // Bước 3: Ghép JSON payload (sub, iat, exp, jti) và ký `Base64URL(header).Base64URL(payload)` bằng HMAC-SHA256.
    const long long now = clock_();
    const std::string payload = "{\"sub\":\"" + subject + "\",\"iat\":" + std::to_string(now) +
                                ",\"exp\":" + std::to_string(now + ttl_) + ",\"jti\":\"" + jti + "\"}";
    const std::string signingInput = headerB64_ + "." + b64Encode(payload);
    return signingInput + "." + b64Encode(sign(signingInput));
}

// ----------------------------------------------------------------------------
// verify
// - Cơ chế: Kiểm tra tuần tự theo nguyên tắc Fail-Fast an toàn:
//           (1) Giới hạn kích thước & đúng 3 phần tách bởi `.`
//           (2) Khớp tuyệt đối `header == headerB64_` (chặn tấn công `alg:none` / đổi alg)
//           (3) So sánh chữ ký constant-time bằng `sodium_memcmp` (chống timing attack)
//           (4) Chỉ giải mã payload và kiểm tra `exp` SAU KHI chữ ký đã hợp lệ.
// - Đầu ra: `TokenVerifyResult` chứa `TokenError` cụ thể hoặc `TokenClaims`.
// ----------------------------------------------------------------------------
TokenVerifyResult TokenService::verify(const std::string &token) const
{
    // Bước 1: Chặn token rỗng/quá dài (kMaxTokenSize) và bắt buộc có đúng 2 dấu chấm (3 phần header.payload.sig).
    TokenVerifyResult res; // mặc định Malformed
    if (token.empty() || token.size() > kMaxTokenSize)
        return res;

    const auto p1 = token.find('.');
    if (p1 == std::string::npos)
        return res;
    const auto p2 = token.find('.', p1 + 1);
    if (p2 == std::string::npos || token.find('.', p2 + 1) != std::string::npos)
        return res;

    const std::string header = token.substr(0, p1);
    const std::string payloadB64 = token.substr(p1 + 1, p2 - p1 - 1);
    const std::string sigB64 = token.substr(p2 + 1);

    // Bước 2: So khớp chính xác header với headerB64_ cố định của server để chặn "alg":"none" và đổi thuật toán.
    if (header != headerB64_)
    {
        res.error = TokenError::BadHeader;
        return res;
    }

    // Bước 3: Giải mã chữ ký, tính lại HMAC kỳ vọng trên `header.payload` và so sánh constant-time (chống timing attack).
    std::string sig;
    if (!b64Decode(sigB64, sig))
        return res;
    const std::string expected = sign(token.substr(0, p2));
    if (sig.size() != expected.size() ||
        sodium_memcmp(sig.data(), expected.data(), expected.size()) != 0)
    {
        res.error = TokenError::BadSignature;
        return res;
    }

    // Bước 4: Chỉ sau khi chữ ký hợp lệ mới giải mã payload, đọc các claim bắt buộc và kiểm tra hạn `exp`.
    std::string payload;
    if (!b64Decode(payloadB64, payload))
        return res;
    TokenClaims c;
    if (!findString(payload, "sub", c.subject) || !findString(payload, "jti", c.id) ||
        !findInt(payload, "iat", c.issuedAt) || !findInt(payload, "exp", c.expiresAt))
        return res;

    if (clock_() >= c.expiresAt)
    {
        res.error = TokenError::Expired;
        return res;
    }
    res.error = TokenError::None;
    res.claims = c;
    return res;
}
