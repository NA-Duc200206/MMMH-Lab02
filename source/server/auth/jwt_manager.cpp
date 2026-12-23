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
    // TODO: Part 1 - encode header + payload (sub, username, jti, iat, exp) and sign.
    (void)ttl_seconds_;
    return {};
}

std::optional<JwtClaims> JwtManager::verifyToken(std::string_view /*token*/,
                                                 std::int64_t /*now_unix*/) const {
    // TODO: Part 1 - verify signature in constant time, check exp, and reject revoked jti.
    return std::nullopt;
}

void JwtManager::revokeToken(std::string_view /*jti*/) {
    // TODO: Part 1 - insert jti into revoked_jtis_ under mutex_.
    (void)mutex_;
    (void)revoked_jtis_;
}

bool JwtManager::isRevoked(std::string_view /*jti*/) const {
    // TODO: Part 1 - check whether jti exists in revoked_jtis_ under mutex_.
    return false;
}

}  // namespace secnote::server
