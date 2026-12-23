#pragma once

#include "client/api_client.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace secnote::client {

struct AuthSession {
    std::string user_id;
    std::string username;
    std::string jwt_token;
    std::vector<std::uint8_t> kdf_salt;
};

// TODO: Part 1 - implement client-side register/login/logout and local session storage.
class AuthClient {
public:
    explicit AuthClient(const ApiClient& api);

    bool registerUser(const std::string& username,
                      const std::string& password,
                      std::string* error_out = nullptr) const;

    std::optional<AuthSession> login(const std::string& username,
                                     const std::string& password,
                                     std::string* error_out = nullptr) const;

    bool logout(const std::string& token, std::string* error_out = nullptr) const;

    // Local session file helpers so CLI commands can reuse the active JWT & kdf_salt.
    static bool saveSession(const AuthSession& session, const std::string& session_file_path);
    static std::optional<AuthSession> loadSession(const std::string& session_file_path);
    static bool clearSession(const std::string& session_file_path);

private:
    const ApiClient& api_;
};

}  // namespace secnote::client
