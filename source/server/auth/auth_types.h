#pragma once

#include "server/http/http_types.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace secnote::server {

// Thông tin người dùng đã xác thực hợp lệ từ JWT, truyền vào handler/service.
struct AuthContext {
    std::string user_id;
    std::string username;
};

// Bản ghi đầy đủ một người dùng trong bảng `users`.
struct UserRecord {
    std::string user_id;
    std::string username;
    std::string password_hash;
    std::vector<std::uint8_t> kdf_salt;
    std::int64_t created_at = 0;
};

// Kết quả trả về của nghiệp vụ đăng ký tài khoản.
struct RegisterResult {
    bool ok = false;
    std::string error_message;
    std::string user_id;
    std::vector<std::uint8_t> kdf_salt;
};

// Kết quả trả về của nghiệp vụ đăng nhập (kèm JWT và kdf_salt cho client).
struct LoginResult {
    bool ok = false;
    std::string error_message;
    std::string jwt_token;
    std::string user_id;
    std::vector<std::uint8_t> kdf_salt;
};

// Hợp đồng xác thực request dùng chung cho Phần 2, 3, 4 (dễ mock khi viết test).
class IAuthVerifier {
public:
    virtual ~IAuthVerifier() = default;
    // Kiểm tra Bearer JWT trong header Authorization; trả nullopt nếu thiếu hoặc không hợp lệ.
    virtual std::optional<AuthContext> verify(const HttpRequest& request) const = 0;
};

}  // namespace secnote::server
