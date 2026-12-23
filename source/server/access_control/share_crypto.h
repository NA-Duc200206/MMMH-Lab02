#pragma once

#include "server/access_control/share_policy.h"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace secnote::server {

class ShareCrypto {
public:
    explicit ShareCrypto(std::vector<std::uint8_t> server_link_secret);
    ~ShareCrypto();

    ShareCrypto(const ShareCrypto&) = delete;
    ShareCrypto& operator=(const ShareCrypto&) = delete;

    ShareCrypto(ShareCrypto&& other) noexcept;
    ShareCrypto& operator=(ShareCrypto&& other) noexcept;

    // Generates a 128-bit CSPRNG share_id encoded as Base64URL (no padding).
    static std::string generateShareId();

    // Canonical string bound into HMAC-SHA256 signature.
    static std::string buildCanonicalPayload(std::string_view share_id,
                                             std::string_view note_id,
                                             std::int64_t expires_at,
                                             std::int64_t max_views,
                                             bool require_auth,
                                             std::string_view allowed_user_id,
                                             ShareMode share_mode);

    std::string computeHmacSig(std::string_view canonical) const;

    // Constant-time comparison using OpenSSL CRYPTO_memcmp.
    bool verifyHmacSig(std::string_view canonical, std::string_view provided_sig) const;

private:
    std::vector<std::uint8_t> server_link_secret_;
};

}  // namespace secnote::server
