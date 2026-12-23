#pragma once

#include "server/auth/auth_types.h"
#include "server/db/database.h"

#include <optional>
#include <string>

namespace secnote::server {

// TODO: Part 1 - orchestrate UserRepository, PasswordHasher (Argon2id + salt + pepper),
// and JwtManager (token issuance, verification, revocation).
class AuthService final : public IAuthVerifier {
public:
    explicit AuthService(Database& db);

    std::optional<AuthContext> verify(const HttpRequest& request) const override;

    bool registerUser(const std::string& username, const std::string& password);
    std::optional<std::string> login(const std::string& username, const std::string& password);
    void logout(const std::string& token);

private:
    Database& db_;
};

}  // namespace secnote::server
