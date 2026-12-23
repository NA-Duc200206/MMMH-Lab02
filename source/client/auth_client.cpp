#include "client/auth_client.h"

namespace secnote::client {

AuthClient::AuthClient(const ApiClient& api) : api_(api) {}

bool AuthClient::registerUser(const std::string& /*username*/,
                              const std::string& /*password*/,
                              std::string* error_out) const {
    // TODO: Part 1 - call POST /api/v1/auth/register with username & password.
    (void)api_;
    if (error_out != nullptr) {
        *error_out = "TODO: Part 1 - registerUser not implemented yet";
    }
    return false;
}

std::optional<AuthSession> AuthClient::login(const std::string& /*username*/,
                                             const std::string& /*password*/,
                                             std::string* error_out) const {
    // TODO: Part 1 - call POST /api/v1/auth/login and return AuthSession (jwt_token + kdf_salt).
    if (error_out != nullptr) {
        *error_out = "TODO: Part 1 - login not implemented yet";
    }
    return std::nullopt;
}

bool AuthClient::logout(const std::string& /*token*/, std::string* error_out) const {
    // TODO: Part 1 - call POST /api/v1/auth/logout with Bearer JWT.
    if (error_out != nullptr) {
        *error_out = "TODO: Part 1 - logout not implemented yet";
    }
    return false;
}

bool AuthClient::saveSession(const AuthSession& /*session*/,
                             const std::string& /*session_file_path*/) {
    // TODO: Part 1 - persist active JWT & kdf_salt with restrictive file permissions (0600).
    return false;
}

std::optional<AuthSession> AuthClient::loadSession(const std::string& /*session_file_path*/) {
    // TODO: Part 1 - load saved AuthSession from session_file_path.
    return std::nullopt;
}

bool AuthClient::clearSession(const std::string& /*session_file_path*/) {
    // TODO: Part 1 - remove saved session file on logout.
    return false;
}

}  // namespace secnote::client
