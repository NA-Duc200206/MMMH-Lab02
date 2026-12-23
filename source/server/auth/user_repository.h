#pragma once

#include "server/auth/auth_types.h"
#include "server/db/database.h"

#include <optional>
#include <string>

namespace secnote::server {

// TODO: Part 1 - implement SQLite CRUD for the users table.
class UserRepository {
public:
    explicit UserRepository(Database& db);

    // Thêm một user mới vào bảng `users`; trả false nếu trùng username hoặc lỗi DB.
    bool insertUser(const UserRecord& user);
    // Tìm user theo username (dùng lúc đăng nhập để đối chiếu hash và lấy kdf_salt).
    std::optional<UserRecord> findByUsername(const std::string& username) const;
    // Tìm user theo khóa chính user_id.
    std::optional<UserRecord> findById(const std::string& user_id) const;
    // Kiểm tra username đã tồn tại trong bảng `users` hay chưa.
    bool usernameExists(const std::string& username) const;

private:
    Database& db_;
};

}  // namespace secnote::server
