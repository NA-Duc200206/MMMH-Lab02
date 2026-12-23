#include "common/crypto_dh.h"

#include "common/crypto_aes_gcm.h"

#include <stdexcept>

namespace secnote::common {

DhKeyPair generateX25519KeyPair() {
    throw std::logic_error("TODO: Part 3 - implement X25519 key pair generation");
}

std::vector<std::uint8_t> deriveSessionKey(std::span<const std::uint8_t> /*my_private_key*/,
                                           std::span<const std::uint8_t> /*peer_public_key*/,
                                           std::span<const std::uint8_t> /*info*/) {
    throw std::logic_error("TODO: Part 3 - implement X25519 + HKDF-SHA256 session key derivation");
}

void clearKeyBuffer(std::vector<std::uint8_t>& key) {
    if (!key.empty()) {
        secureZero(key.data(), key.size());
        key.clear();
    }
}

}  // namespace secnote::common
