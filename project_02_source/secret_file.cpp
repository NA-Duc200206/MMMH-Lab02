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

std::string loadOrCreateSecretFile(const std::string &path, std::size_t bytes)
{
    if (sodium_init() < 0)
        throw std::runtime_error("Không khởi tạo được libsodium");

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
