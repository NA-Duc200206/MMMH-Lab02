#pragma once

#include "server/http/http_types.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace secnote::server {

struct AuthContext {
    std::string user_id;
    std::string username;
};

struct UserRecord {
    std::string user_id;
    std::string username;
    std::string password_hash;
    std::vector<std::uint8_t> kdf_salt;
    std::int64_t created_at = 0;
};

struct RegisterResult {
    bool ok = false;
    std::string error_message;
    std::string user_id;
    std::vector<std::uint8_t> kdf_salt;
};

struct LoginResult {
    bool ok = false;
    std::string error_message;
    std::string jwt_token;
    std::string user_id;
    std::vector<std::uint8_t> kdf_salt;
};

class IAuthVerifier {
public:
    virtual ~IAuthVerifier() = default;
    virtual std::optional<AuthContext> verify(const HttpRequest& request) const = 0;
};

}  // namespace secnote::server
