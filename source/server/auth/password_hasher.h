#pragma once

#include <string>
#include <string_view>

namespace secnote::server {

// TODO: Part 1 - implement Argon2id + random salt + server pepper hashing using libsodium.
class PasswordHasher {
public:
    // Lưu chuỗi pepper bí mật phía server (tự xóa sạch RAM khi destructor chạy).
    explicit PasswordHasher(std::string pepper);
    ~PasswordHasher();

    PasswordHasher(const PasswordHasher&) = delete;
    PasswordHasher& operator=(const PasswordHasher&) = delete;

    // Ghép mật khẩu với pepper rồi băm Argon2id (tự sinh random salt); trả chuỗi hash để lưu DB.
    std::string hashPassword(std::string_view password) const;

    // Ghép mật khẩu với pepper và đối chiếu với chuỗi Argon2id đã lưu trong DB.
    bool verifyPassword(std::string_view password, std::string_view stored_hash) const;

private:
    std::string pepper_;
};

}  // namespace secnote::server
