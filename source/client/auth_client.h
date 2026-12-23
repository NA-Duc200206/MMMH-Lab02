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

    // Gọi POST /api/v1/auth/register để đăng ký tài khoản mới.
    bool registerUser(const std::string& username,
                      const std::string& password,
                      std::string* error_out = nullptr) const;

    // Gọi POST /api/v1/auth/login; trả AuthSession (jwt_token + kdf_salt) nếu thành công.
    std::optional<AuthSession> login(const std::string& username,
                                     const std::string& password,
                                     std::string* error_out = nullptr) const;

    // Gọi POST /api/v1/auth/logout kèm Bearer JWT để thu hồi phiên trên server.
    bool logout(const std::string& token, std::string* error_out = nullptr) const;

    // Lưu phiên hiện tại (JWT & kdf_salt) ra file cục bộ với quyền 0600 để CLI dùng lại.
    static bool saveSession(const AuthSession& session, const std::string& session_file_path);
    // Đọc phiên làm việc đã lưu từ file cục bộ; trả nullopt nếu chưa đăng nhập hoặc lỗi.
    static std::optional<AuthSession> loadSession(const std::string& session_file_path);
    // Xóa file phiên cục bộ khi người dùng đăng xuất.
    static bool clearSession(const std::string& session_file_path);

private:
    const ApiClient& api_;
};

}  // namespace secnote::client
