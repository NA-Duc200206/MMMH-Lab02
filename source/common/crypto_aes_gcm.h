#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace secnote::common {

struct AesGcmEncrypted {
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> iv;        // 12 bytes (96-bit nonce)
    std::vector<std::uint8_t> auth_tag;  // 16 bytes (128-bit GCM tag)
};

// Sinh `length` byte ngẫu nhiên an toàn mật mã bằng OpenSSL RAND_bytes.
std::vector<std::uint8_t> generateRandomBytes(std::size_t length);

// Xóa sạch vùng nhớ nhạy cảm (khóa/mật khẩu) bằng OpenSSL OPENSSL_cleanse.
void secureZero(void* ptr, std::size_t length);

// TODO: Part 2 - Mã hóa plaintext bằng AES-256-GCM (tự sinh IV 12 byte, trả kèm tag 16 byte).
AesGcmEncrypted encryptAes256Gcm(std::span<const std::uint8_t> plaintext,
                                 std::span<const std::uint8_t> key,
                                 std::span<const std::uint8_t> aad = {});

// TODO: Part 2 - Xác thực auth_tag + aad và giải mã; phải ném lỗi nếu dữ liệu bị sửa hoặc sai khóa.
std::vector<std::uint8_t> decryptAes256Gcm(const AesGcmEncrypted& encrypted,
                                           std::span<const std::uint8_t> key,
                                           std::span<const std::uint8_t> aad = {});

}  // namespace secnote::common
