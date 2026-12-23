#include "common/crypto_aes_gcm.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <limits>
#include <stdexcept>

namespace secnote::common {

std::vector<std::uint8_t> generateRandomBytes(std::size_t length) {
    if (length > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::invalid_argument("Requested random byte length exceeds OpenSSL limit");
    }
    std::vector<std::uint8_t> buffer(length);
    if (length > 0 && RAND_bytes(buffer.data(), static_cast<int>(length)) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }
    return buffer;
}

void secureZero(void* ptr, std::size_t length) {
    if (ptr != nullptr && length > 0) {
        OPENSSL_cleanse(ptr, length);
    }
}

AesGcmEncrypted encryptAes256Gcm(std::span<const std::uint8_t> /*plaintext*/,
                                 std::span<const std::uint8_t> /*key*/,
                                 std::span<const std::uint8_t> /*aad*/) {
    throw std::logic_error("TODO: Part 2 - implement AES-256-GCM");
}

std::vector<std::uint8_t> decryptAes256Gcm(const AesGcmEncrypted& /*encrypted*/,
                                           std::span<const std::uint8_t> /*key*/,
                                           std::span<const std::uint8_t> /*aad*/) {
    throw std::logic_error("TODO: Part 2 - implement AES-256-GCM");
}

}  // namespace secnote::common
