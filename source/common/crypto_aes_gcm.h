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

// Cryptographically secure random bytes backed by OpenSSL RAND_bytes.
std::vector<std::uint8_t> generateRandomBytes(std::size_t length);

// Best-effort memory cleansing backed by OpenSSL OPENSSL_cleanse.
void secureZero(void* ptr, std::size_t length);

// TODO: Part 2 - implement AES-256-GCM encryption/decryption using OpenSSL EVP.
AesGcmEncrypted encryptAes256Gcm(std::span<const std::uint8_t> plaintext,
                                 std::span<const std::uint8_t> key,
                                 std::span<const std::uint8_t> aad = {});

std::vector<std::uint8_t> decryptAes256Gcm(const AesGcmEncrypted& encrypted,
                                           std::span<const std::uint8_t> key,
                                           std::span<const std::uint8_t> aad = {});

}  // namespace secnote::common
