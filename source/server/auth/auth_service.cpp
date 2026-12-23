#include "server/auth/auth_service.h"

namespace secnote::server {

AuthService::AuthService(Database& db) : db_(db) {}

std::optional<AuthContext> AuthService::verify(const HttpRequest& /*request*/) const {
    // TODO: Part 1 - verify Bearer JWT signature, expiry, and denylist.
    (void)db_;
    return std::nullopt;
}

bool AuthService::registerUser(const std::string& /*username*/, const std::string& /*password*/) {
    // TODO: Part 1 - hash password with Argon2id + random salt + server pepper.
    return false;
}

std::optional<std::string> AuthService::login(const std::string& /*username*/,
                                              const std::string& /*password*/) {
    // TODO: Part 1 - verify password and issue signed JWT.
    return std::nullopt;
}

void AuthService::logout(const std::string& /*token*/) {
    // TODO: Part 1 - revoke token jti if denylist is enabled.
}

}  // namespace secnote::server
