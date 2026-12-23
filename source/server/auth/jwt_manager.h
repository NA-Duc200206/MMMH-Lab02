#pragma once

#include "server/auth/auth_types.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace secnote::server {

// Dữ liệu claims nằm trong payload của JWT.
struct JwtClaims {
    std::string sub;
    std::string username;
    std::int64_t iat = 0;
    std::int64_t exp = 0;
};

// TODO: Part 1 - Ký và xác thực JWT (HS256) kèm kiểm tra hạn exp.
class JwtManager {
public:
    // Lưu khóa ký JWT và thời hạn sống (giây); tự xóa khóa trong destructor.
    explicit JwtManager(std::vector<std::uint8_t> signing_secret,
                        std::int64_t ttl_seconds = 3600);
    ~JwtManager();

    JwtManager(const JwtManager&) = delete;
    JwtManager& operator=(const JwtManager&) = delete;

    // Ký và phát hành JWT chứa sub, username, iat và exp = now_unix + ttl.
    std::string issueToken(const AuthContext& user, std::int64_t now_unix) const;
    // Kiểm tra cấu trúc, chữ ký (constant-time) và hạn exp; trả nullopt nếu sai hoặc hết hạn.
    std::optional<JwtClaims> verifyToken(std::string_view token, std::int64_t now_unix) const;

private:
    std::vector<std::uint8_t> signing_secret_;
    std::int64_t ttl_seconds_ = 3600;
};

}  // namespace secnote::server
