#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Không gian tên chứa các tiện ích mật mã dùng chung giữa client và server (Base64, RNG, Argon2id, AES-256-GCM).
namespace secnote::crypto {

constexpr std::size_t kAes256KeyBytes = 32;
constexpr std::size_t kGcmIvBytes = 12;
constexpr std::size_t kGcmTagBytes = 16;
constexpr std::size_t kKdfSaltBytes = 16;
constexpr std::size_t kX25519KeyBytes = 32;

// Cặp khóa X25519 dùng cho trao đổi khóa Diffie-Hellman (E2EE).
struct X25519KeyPair {
    std::vector<std::uint8_t> public_key;
    std::vector<std::uint8_t> private_key;
};

// Kết quả mã hóa AES-256-GCM gồm bản mã, IV (12 byte) và thẻ xác thực tag (16 byte).
struct AesGcmPayload {
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> iv;
    std::vector<std::uint8_t> auth_tag;
};

// Mã hóa mảng byte sang chuỗi Base64 chuẩn (có padding '=').
std::string toBase64(const std::vector<std::uint8_t>& data);
// Giải mã chuỗi Base64 chuẩn về mảng byte; trả std::nullopt nếu chuỗi không hợp lệ.
std::optional<std::vector<std::uint8_t>> fromBase64(std::string_view encoded);

// Mã hóa mảng byte sang chuỗi Base64URL an toàn cho URL (không padding, dùng cho ID và #k=).
std::string toBase64Url(const std::vector<std::uint8_t>& data);
// Giải mã chuỗi Base64URL không padding về mảng byte; trả std::nullopt nếu sai định dạng hoặc có ký tự thừa.
std::optional<std::vector<std::uint8_t>> fromBase64Url(std::string_view encoded);

// Sinh `length` byte ngẫu nhiên an toàn bằng OpenSSL RAND_bytes; ném exception nếu lỗi RNG.
std::vector<std::uint8_t> randomBytes(std::size_t length);

// Xóa sạch dữ liệu nhạy cảm (khóa) khỏi vùng nhớ [ptr, ptr + length) bằng OPENSSL_cleanse.
void secureZero(void* ptr, std::size_t length);

// Dẫn xuất Master Key 32-byte từ mật khẩu + salt 16-byte bằng Argon2id (libsodium).
// Đặt low_cost = true chỉ trong unit test để giảm chi phí CPU/RAM.
std::vector<std::uint8_t> deriveMasterKey(const std::string& password,
                                          const std::vector<std::uint8_t>& salt,
                                          bool low_cost = false);

// Mã hóa dữ liệu bằng AES-256-GCM (khóa 32-byte, tự sinh IV 12-byte, kèm AAD tùy chọn) và trả {ciphertext, iv, auth_tag}.
AesGcmPayload aes256GcmEncrypt(const std::vector<std::uint8_t>& plaintext,
                               const std::vector<std::uint8_t>& key,
                               const std::vector<std::uint8_t>& aad = {});

// Giải mã và xác thực thẻ GCM (tag 16-byte); trả std::nullopt nếu sai khóa/AAD hoặc dữ liệu bị sửa.
std::optional<std::vector<std::uint8_t>> aes256GcmDecrypt(
    const AesGcmPayload& payload,
    const std::vector<std::uint8_t>& key,
    const std::vector<std::uint8_t>& aad = {});

// Đóng gói payload AES-GCM thành blob liên tiếp [12B IV | 16B TAG | ciphertext] (dùng cho metadata như tên file).
std::vector<std::uint8_t> packAesGcm(const AesGcmPayload& payload);
// Tách blob [12B IV | 16B TAG | ciphertext] về AesGcmPayload; trả std::nullopt nếu blob ngắn hơn 28 byte.
std::optional<AesGcmPayload> unpackAesGcm(const std::vector<std::uint8_t>& blob);

// Sinh cặp khóa X25519 (32-byte public, 32-byte private) bằng libsodium crypto_scalarmult_base.
X25519KeyPair generateX25519KeyPair();

// Dẫn xuất cặp khóa X25519 tất định từ seed 32-byte (dùng để suy ra khóa định danh E2EE từ Master Key).
X25519KeyPair x25519KeyPairFromSeed(const std::vector<std::uint8_t>& seed);

// Tính bí mật chung X25519 (32-byte) từ khóa bí mật của mình và khóa công khai của đối phương.
// Trả std::nullopt nếu kích thước khóa sai hoặc điểm công khai không hợp lệ (all-zero shared secret).
std::optional<std::vector<std::uint8_t>> x25519SharedSecret(
    const std::vector<std::uint8_t>& my_private_key,
    const std::vector<std::uint8_t>& peer_public_key);

// Dẫn xuất khóa đối xứng bằng HKDF-SHA256 (OpenSSL EVP_PKEY_HKDF).
std::vector<std::uint8_t> hkdfSha256(const std::vector<std::uint8_t>& ikm,
                                     const std::vector<std::uint8_t>& salt = {},
                                     const std::vector<std::uint8_t>& info = {},
                                     std::size_t output_len = kAes256KeyBytes);

}  // namespace secnote::crypto
