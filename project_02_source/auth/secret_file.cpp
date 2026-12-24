// ============================================================================
// File: secret_file.cpp — Phần 1: Quản lý tệp khóa bí mật phía server
// Vai trò: Đọc hoặc khởi tạo nguyên tử các khóa bí mật của server (`pepper.key`,
//          `jwt.key`) với quyền truy cập nghiêm ngặt `0600` (chỉ chủ sở hữu).
// ============================================================================
#include "secret_file.h"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sodium.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace
{
[[noreturn]] void fail(const std::string &what, const std::string &path)
{
    throw std::runtime_error(what + ": " + path + " (" + std::strerror(errno) + ")");
}

// Ghi toàn bộ `n` byte ra file descriptor `fd`, tự lặp lại nếu bị ngắt bởi tín hiệu (EINTR).
bool writeAll(int fd, const char *data, std::size_t n)
{
    while (n > 0)
    {
        ssize_t w = ::write(fd, data, n);
        if (w < 0)
        {
            if (errno == EINTR)
                continue;
            return false;
        }
        data += w;
        n -= static_cast<std::size_t>(w);
    }
    return true;
}
} // namespace

// ----------------------------------------------------------------------------
// loadOrCreateSecretFile
// - Cơ chế:
//   * Nhánh 1 (đã có tệp): mở với `O_CLOEXEC`, dùng `fstat` kiểm tra mask `077`
//     (từ chối nếu group/other có quyền đọc/ghi), kiểm tra đủ độ dài tối thiểu rồi đọc hết.
//   * Nhánh 2 (chưa có tệp): sinh khóa bằng CSPRNG `randombytes_buf` và tạo tệp
//     nguyên tử bằng cờ `O_CREAT | O_EXCL` với quyền `0600` (chống race condition).
// - Đầu vào: Đường dẫn `path` và số byte tối thiểu `bytes`.
// ----------------------------------------------------------------------------
std::string loadOrCreateSecretFile(const std::string &path, std::size_t bytes)
{
    if (sodium_init() < 0)
        throw std::runtime_error("Không khởi tạo được libsodium");

    // Nhánh 1 (tệp đã tồn tại): kiểm tra quyền bắt buộc 0600, đủ độ dài tối thiểu và đọc trọn nội dung (xử lý EINTR).
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd >= 0)
    {
        struct stat st
        {
        };
        if (::fstat(fd, &st) != 0)
        {
            ::close(fd);
            fail("Không đọc được thông tin tệp bí mật", path);
        }
        // Chặn tệp có quyền đọc/ghi cho group hoặc other ((st_mode & 077) != 0).
        if ((st.st_mode & 077) != 0)
        {
            ::close(fd);
            throw std::runtime_error("Tệp bí mật có quyền quá rộng (cần chmod 600): " + path);
        }
        if (static_cast<std::size_t>(st.st_size) < bytes)
        {
            ::close(fd);
            throw std::runtime_error("Tệp bí mật quá ngắn: " + path);
        }
        std::string out(static_cast<std::size_t>(st.st_size), '\0');
        std::size_t got = 0;
        while (got < out.size())
        {
            ssize_t r = ::read(fd, &out[got], out.size() - got);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0)
            {
                ::close(fd);
                fail("Không đọc được tệp bí mật", path);
            }
            got += static_cast<std::size_t>(r);
        }
        ::close(fd);
        return out;
    }
    if (errno != ENOENT)
        fail("Không mở được tệp bí mật", path);

    // Nhánh 2 (chưa tồn tại): sinh khóa ngẫu nhiên bằng randombytes_buf rồi tạo tệp nguyên tử O_CREAT|O_EXCL quyền 0600.
    std::string secret(bytes, '\0');
    randombytes_buf(&secret[0], secret.size());

    // O_EXCL: không ghi đè nếu có tiến trình khác vừa tạo tệp
    fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        fail("Không tạo được tệp bí mật", path);
    bool ok = writeAll(fd, secret.data(), secret.size());
    ::close(fd);
    if (!ok)
        fail("Không ghi được tệp bí mật", path);
    return secret;
}
