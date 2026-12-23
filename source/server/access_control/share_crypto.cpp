#include "server/access_control/share_crypto.h"

#include "common/config.h"
#include "common/crypto_aes_gcm.h"

#include <stdexcept>
#include <utility>

namespace secnote::server {

ShareCrypto::ShareCrypto(std::vector<std::uint8_t> server_link_secret)
    : server_link_secret_(std::move(server_link_secret)) {
    if (server_link_secret_.size() < common::kLinkSecretMinBytes) {
        throw std::invalid_argument("server_link_secret must be at least 32 bytes");
    }
}

ShareCrypto::~ShareCrypto() {
    if (!server_link_secret_.empty()) {
        common::secureZero(server_link_secret_.data(), server_link_secret_.size());
        server_link_secret_.clear();
    }
}

ShareCrypto::ShareCrypto(ShareCrypto&& other) noexcept
    : server_link_secret_(std::move(other.server_link_secret_)) {
    other.server_link_secret_.clear();
}

ShareCrypto& ShareCrypto::operator=(ShareCrypto&& other) noexcept {
    if (this != &other) {
        if (!server_link_secret_.empty()) {
            common::secureZero(server_link_secret_.data(), server_link_secret_.size());
        }
        server_link_secret_ = std::move(other.server_link_secret_);
        other.server_link_secret_.clear();
    }
    return *this;
}

std::string ShareCrypto::generateShareId() {
    // TODO: Part 4 - generate 128-bit CSPRNG share_id encoded as Base64URL.
    return {};
}

std::string ShareCrypto::buildCanonicalPayload(std::string_view /*share_id*/,
                                               std::string_view /*note_id*/,
                                               std::int64_t /*expires_at*/,
                                               std::int64_t /*max_views*/,
                                               bool /*require_auth*/,
                                               std::string_view /*allowed_user_id*/,
                                               ShareMode /*share_mode*/) {
    // TODO: Part 4 - serialize metadata fields into canonical HMAC input string.
    return {};
}

std::string ShareCrypto::computeHmacSig(std::string_view /*canonical*/) const {
    // TODO: Part 4 - compute HMAC-SHA256(server_link_secret_, canonical) in Base64URL.
    return {};
}

bool ShareCrypto::verifyHmacSig(std::string_view /*canonical*/,
                                std::string_view /*provided_sig*/) const {
    // TODO: Part 4 - verify HMAC-SHA256 signature in constant time (CRYPTO_memcmp).
    return false;
}

}  // namespace secnote::server
