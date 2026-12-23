#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace secnote::crypto {

constexpr std::size_t kAes256KeyBytes = 32;
constexpr std::size_t kGcmIvBytes = 12;
constexpr std::size_t kGcmTagBytes = 16;
constexpr std::size_t kKdfSaltBytes = 16;

struct AesGcmPayload {
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> iv;
    std::vector<std::uint8_t> auth_tag;
};

// Base64 (chuẩn có padding '=') và Base64URL (không padding, dùng cho ID / #k= trên URL).
std::string toBase64(const std::vector<std::uint8_t>& data);
std::optional<std::vector<std::uint8_t>> fromBase64(std::string_view encoded);

std::string toBase64Url(const std::vector<std::uint8_t>& data);
std::optional<std::vector<std::uint8_t>> fromBase64Url(std::string_view encoded);

// Sinh byte ngẫu nhiên an toàn bằng OpenSSL RAND_bytes.
std::vector<std::uint8_t> randomBytes(std::size_t length);

// Xóa sạch dữ liệu nhạy cảm (khóa) khỏi bộ nhớ.
void secureZero(void* ptr, std::size_t length);

// Dẫn xuất Master Key 32-byte từ mật khẩu + salt 16-byte bằng Argon2id (libsodium).
// Đặt low_cost = true chỉ trong unit test để chạy nhanh.
std::vector<std::uint8_t> deriveMasterKey(const std::string& password,
                                          const std::vector<std::uint8_t>& salt,
                                          bool low_cost = false);

// Mã hóa / giải mã AES-256-GCM (OpenSSL EVP). Trả std::nullopt nếu sai khóa/AAD hoặc dữ liệu bị sửa.
AesGcmPayload aes256GcmEncrypt(const std::vector<std::uint8_t>& plaintext,
                               const std::vector<std::uint8_t>& key,
                               const std::vector<std::uint8_t>& aad = {});

std::optional<std::vector<std::uint8_t>> aes256GcmDecrypt(
    const AesGcmPayload& payload,
    const std::vector<std::uint8_t>& key,
    const std::vector<std::uint8_t>& aad = {});

// Đóng gói [12B IV | 16B TAG | ciphertext] cho metadata nhỏ gọn (ví dụ tên file).
std::vector<std::uint8_t> packAesGcm(const AesGcmPayload& payload);
std::optional<AesGcmPayload> unpackAesGcm(const std::vector<std::uint8_t>& blob);

}  // namespace secnote::crypto
