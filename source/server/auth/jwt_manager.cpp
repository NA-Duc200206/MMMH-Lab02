#include "server/auth/jwt_manager.h"

#include "common/crypto_aes_gcm.h"

#include <utility>

namespace secnote::server {

JwtManager::JwtManager(std::vector<std::uint8_t> signing_secret, std::int64_t ttl_seconds)
    : signing_secret_(std::move(signing_secret)), ttl_seconds_(ttl_seconds) {}

JwtManager::~JwtManager() {
    if (!signing_secret_.empty()) {
        common::secureZero(signing_secret_.data(), signing_secret_.size());
        signing_secret_.clear();
    }
}

std::string JwtManager::issueToken(const AuthContext& /*user*/, std::int64_t /*now_unix*/) const {
    // TODO: Part 1 - encode header + payload (sub, username, iat, exp) and sign HS256.
    (void)ttl_seconds_;
    return {};
}

std::optional<JwtClaims> JwtManager::verifyToken(std::string_view /*token*/,
                                                 std::int64_t /*now_unix*/) const {
    // TODO: Part 1 - verify HS256 signature in constant time and check exp > now_unix.
    return std::nullopt;
}

}  // namespace secnote::server
