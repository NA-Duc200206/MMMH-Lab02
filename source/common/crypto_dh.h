#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace secnote::common {

struct DhKeyPair {
    std::vector<std::uint8_t> public_key;
    std::vector<std::uint8_t> private_key;
};

// TODO: Part 3 - implement X25519 Diffie-Hellman key exchange & HKDF-SHA256.
DhKeyPair generateX25519KeyPair();

std::vector<std::uint8_t> deriveSessionKey(std::span<const std::uint8_t> my_private_key,
                                           std::span<const std::uint8_t> peer_public_key,
                                           std::span<const std::uint8_t> info = {});

void clearKeyBuffer(std::vector<std::uint8_t>& key);

}  // namespace secnote::common
