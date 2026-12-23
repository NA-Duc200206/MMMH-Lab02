#pragma once

#include "server/auth/auth_types.h"
#include "server/auth/jwt_manager.h"
#include "server/db/database.h"

#include <optional>
#include <string>

namespace secnote::server {

// TODO: Part 1 - Gộp băm mật khẩu (Argon2id + salt + pepper bằng libsodium),
// truy vấn bảng `users` và phát hành/xác thực JWT qua JwtManager.
class AuthService final : public IAuthVerifier {
public:
    // Khởi tạo với DB, JwtManager và chuỗi pepper phía server (tự xóa RAM khi hủy).
    AuthService(Database& db, JwtManager& jwt, std::string pepper);
    ~AuthService() override;

    AuthService(const AuthService&) = delete;
    AuthService& operator=(const AuthService&) = delete;

    // Đọc Bearer JWT từ request, xác thực qua JwtManager và trả AuthContext (hoặc nullopt).
    std::optional<AuthContext> verify(const HttpRequest& request) const override;

    // Đăng ký tài khoản: validate, kiểm tra trùng username, băm Argon2id+pepper, sinh kdf_salt, lưu DB.
    RegisterResult registerUser(const std::string& username, const std::string& password);

    // Đăng nhập: tra user, đối chiếu hash Argon2id+pepper, cấp JWT và trả kèm kdf_salt.
    LoginResult login(const std::string& username, const std::string& password);

private:
    Database& db_;
    JwtManager& jwt_;
    std::string pepper_;
};

}  // namespace secnote::server
