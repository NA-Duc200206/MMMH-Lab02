#pragma once

#include "server/auth/auth_types.h"

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace secnote::server {

struct JwtClaims {
    std::string sub;
    std::string username;
    std::string jti;
    std::int64_t iat = 0;
    std::int64_t exp = 0;
};

// TODO: Part 1 - implement JWT signing (HS256/EdDSA), verification, expiration & jti denylist.
class JwtManager {
public:
    // Lưu khóa ký JWT và thời hạn sống mặc định (giây); tự xóa khóa trong destructor.
    explicit JwtManager(std::vector<std::uint8_t> signing_secret,
                        std::int64_t ttl_seconds = 3600);
    ~JwtManager();

    JwtManager(const JwtManager&) = delete;
    JwtManager& operator=(const JwtManager&) = delete;

    // Ký và phát hành JWT mới chứa sub, username, jti duy nhất, iat và exp = now_unix + ttl.
    std::string issueToken(const AuthContext& user, std::int64_t now_unix) const;
    // Kiểm tra cấu trúc, chữ ký (constant-time), hạn exp và denylist jti; trả nullopt nếu sai.
    std::optional<JwtClaims> verifyToken(std::string_view token, std::int64_t now_unix) const;

    // Đưa mã định danh jti vào danh sách thu hồi (dùng khi user đăng xuất).
    void revokeToken(std::string_view jti);
    // Kiểm tra mã jti đã bị thu hồi hay chưa (thread-safe).
    bool isRevoked(std::string_view jti) const;

private:
    std::vector<std::uint8_t> signing_secret_;
    std::int64_t ttl_seconds_ = 3600;
    mutable std::mutex mutex_;
    std::unordered_set<std::string> revoked_jtis_;
};

}  // namespace secnote::server
