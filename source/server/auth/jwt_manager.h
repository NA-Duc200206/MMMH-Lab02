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
    explicit JwtManager(std::vector<std::uint8_t> signing_secret,
                        std::int64_t ttl_seconds = 3600);
    ~JwtManager();

    JwtManager(const JwtManager&) = delete;
    JwtManager& operator=(const JwtManager&) = delete;

    std::string issueToken(const AuthContext& user, std::int64_t now_unix) const;
    std::optional<JwtClaims> verifyToken(std::string_view token, std::int64_t now_unix) const;

    void revokeToken(std::string_view jti);
    bool isRevoked(std::string_view jti) const;

private:
    std::vector<std::uint8_t> signing_secret_;
    std::int64_t ttl_seconds_ = 3600;
    mutable std::mutex mutex_;
    std::unordered_set<std::string> revoked_jtis_;
};

}  // namespace secnote::server
