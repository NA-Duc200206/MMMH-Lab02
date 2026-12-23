#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace secnote::common {

struct ShareUrlParts {
    std::string scheme;
    std::string host;
    std::uint16_t port = 0;
    std::string share_id;
    std::int64_t expires_at = 0;
    std::string sig;
    std::optional<std::string> share_key_b64url;
};

// Builds: <base_url>/api/v1/shares/<share_id>?exp=<expires_at>&sig=<sig>
std::string buildShareUrlBase(std::string_view base_url,
                              std::string_view share_id,
                              std::int64_t expires_at,
                              std::string_view sig);

// Appends the Zero-Knowledge URL fragment: #k=<share_key_b64url>
std::string appendKeyFragment(std::string_view share_url_base,
                              std::string_view share_key_b64url);

// Removes everything starting from the first '#' so keys never reach the server.
std::string stripFragment(std::string_view full_url);

// Parses a full or base temporary share URL into validated components.
std::optional<ShareUrlParts> parseShareUrl(std::string_view full_url);

}  // namespace secnote::common
