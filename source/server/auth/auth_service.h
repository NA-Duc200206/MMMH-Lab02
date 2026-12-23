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

    // Đọc Bearer JWT từ request, xác thực token và trả thông tin user (hoặc nullopt).
    std::optional<AuthContext> verify(const HttpRequest& request) const override;

    // Đăng ký tài khoản mới (validate, kiểm tra trùng, băm Argon2id, sinh kdf_salt, lưu DB).
    bool registerUser(const std::string& username, const std::string& password);
    // Xác thực mật khẩu và trả chuỗi JWT nếu đăng nhập thành công (hoặc nullopt).
    std::optional<std::string> login(const std::string& username, const std::string& password);
    // Thu hồi JWT hiện tại (đưa jti vào danh sách thu hồi).
    void logout(const std::string& token);

private:
    Database& db_;
};

}  // namespace secnote::server
