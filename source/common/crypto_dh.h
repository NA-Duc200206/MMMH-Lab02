#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace secnote::common {

struct DhKeyPair {
    std::vector<std::uint8_t> public_key;
    std::vector<std::uint8_t> private_key;
};

// TODO: Part 3 - Sinh cặp khóa công khai/bí mật X25519 phục vụ trao đổi khóa Diffie-Hellman.
DhKeyPair generateX25519KeyPair();

// TODO: Part 3 - Tính shared secret X25519 và dẫn xuất khóa phiên 256-bit bằng HKDF-SHA256.
std::vector<std::uint8_t> deriveSessionKey(std::span<const std::uint8_t> my_private_key,
                                           std::span<const std::uint8_t> peer_public_key,
                                           std::span<const std::uint8_t> info = {});

// Xóa sạch dữ liệu trong buffer khóa phiên và làm rỗng vector sau khi dùng xong.
void clearKeyBuffer(std::vector<std::uint8_t>& key);

}  // namespace secnote::common
