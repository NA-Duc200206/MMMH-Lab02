#pragma once
#include <cstddef>
#include <string>

// Đọc khóa bí mật từ tệp, nếu chưa có thì sinh ngẫu nhiên và ghi ra với quyền 0600.
// Dùng cho khóa ký JWT và pepper (hai thứ này phải nằm NGOÀI cơ sở dữ liệu).
// Ném std::runtime_error nếu tệp quá ngắn hoặc quyền truy cập quá rộng.
std::string loadOrCreateSecretFile(const std::string &path, std::size_t bytes = 32);
