#include "common/share_url.h"

namespace secnote::common {

std::string buildShareUrlBase(std::string_view /*base_url*/,
                              std::string_view /*share_id*/,
                              std::int64_t /*expires_at*/,
                              std::string_view /*sig*/) {
    // TODO: Part 4 - build <base_url>/api/v1/shares/<share_id>?exp=<expires_at>&sig=<sig>.
    return {};
}

std::string appendKeyFragment(std::string_view /*share_url_base*/,
                              std::string_view /*share_key_b64url*/) {
    // TODO: Part 4 - append Zero-Knowledge fragment #k=<share_key_b64url>.
    return {};
}

std::string stripFragment(std::string_view /*full_url*/) {
    // TODO: Part 4 - strip everything from the first '#' so keys never reach the server.
    return {};
}

std::optional<ShareUrlParts> parseShareUrl(std::string_view /*full_url*/) {
    // TODO: Part 4 - parse and validate scheme, host, port, share_id, exp, sig, optional #k=.
    return std::nullopt;
}

}  // namespace secnote::common
