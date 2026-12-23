#include "server/auth/auth_service.h"

#include "common/crypto_aes_gcm.h"

#include <utility>

namespace secnote::server {

AuthService::AuthService(Database& db, JwtManager& jwt, std::string pepper)
    : db_(db), jwt_(jwt), pepper_(std::move(pepper)) {}

AuthService::~AuthService() {
    if (!pepper_.empty()) {
        common::secureZero(pepper_.data(), pepper_.size());
        pepper_.clear();
    }
}

std::optional<AuthContext> AuthService::verify(const HttpRequest& /*request*/) const {
    // TODO: Part 1 - read request.getBearerToken() and verify via jwt_.verifyToken().
    (void)db_;
    (void)jwt_;
    return std::nullopt;
}

RegisterResult AuthService::registerUser(const std::string& /*username*/,
                                         const std::string& /*password*/) {
    // TODO: Part 1 - validate input, check duplicate username, hash with Argon2id+pepper, insert into `users`.
    return RegisterResult{false, "TODO: Part 1 - registerUser not implemented yet", {}, {}};
}

LoginResult AuthService::login(const std::string& /*username*/,
                               const std::string& /*password*/) {
    // TODO: Part 1 - query `users`, verify Argon2id+pepper hash, issue JWT via jwt_.issueToken().
    return LoginResult{false, "TODO: Part 1 - login not implemented yet", {}, {}, {}};
}

}  // namespace secnote::server
