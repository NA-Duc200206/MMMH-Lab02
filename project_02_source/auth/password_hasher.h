#pragma once
#include <cstddef>
#include <string>

// Băm mật khẩu bằng Argon2id (libsodium).
// Quy trình: pre = HMAC-SHA256(khóa dẫn xuất từ pepper, mật khẩu), rồi Argon2id(pre) với salt ngẫu nhiên.
// Chuỗi trả về dạng "$argon2id$v=19$m=...,t=...,p=...$salt$hash" đã chứa sẵn salt và tham số.
class PasswordHasher
{
  public:
    enum class Cost
    {
        Interactive, // 64 MiB, 2 vòng: mặc định cho đăng nhập
        Moderate,    // 256 MiB, 3 vòng
        Low          // mức tối thiểu của libsodium, CHỈ dùng trong test
    };

    // pepper: bí mật của server, dài ít nhất 16 byte, không được lưu cùng cơ sở dữ liệu
    explicit PasswordHasher(const std::string &pepper, Cost cost = Cost::Interactive);
    ~PasswordHasher();

    std::string hash(const std::string &password) const;
    bool verify(const std::string &encoded, const std::string &password) const;
    // true nếu hash được tạo với tham số yếu hơn cấu hình hiện tại (nên băm lại khi đăng nhập thành công)
    bool needsRehash(const std::string &encoded) const;

  private:
    std::string prehash(const std::string &password) const;

    std::string pepperKey_;
    unsigned long long opsLimit_;
    std::size_t memLimit_;
};
