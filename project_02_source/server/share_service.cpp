#include "server/share_service.h"

#include <utility>

namespace secnote::server {

std::string buildShareUrlBase(std::string_view /*base_url*/,
                              std::string_view /*share_id*/,
                              std::int64_t /*expires_at*/) {
    // TODO: Part 4 - build <base_url>/api/v1/shares/<share_id>?exp=<expires_at>.
    return {};
}

std::string appendKeyFragment(std::string_view /*share_url_base*/,
                              std::string_view /*key_b64url*/) {
    // TODO: Part 4 - append #k=<key_b64url>.
    return {};
}

std::string stripFragment(std::string_view /*full_url*/) {
    // TODO: Part 4 - strip everything starting at '#'.
    return {};
}

std::optional<ShareUrlParts> parseShareUrl(std::string_view /*full_url*/) {
    // TODO: Part 4 - parse scheme, host, port, share_id, exp, and optional #k=.
    return std::nullopt;
}

ShareService::ShareService(ServerDb& db, std::string base_url)
    : db_(db), base_url_(std::move(base_url)) {}

ShareResult<CreateShareOutput> ShareService::createShare(
    const std::string& /*owner_username*/,
    const CreateShareInput& /*input*/,
    std::int64_t /*now_unix*/) {
    // TODO: Part 4 - validate ttl/max_views, verify note ownership, generate 128-bit share_id, INSERT into `share_links`.
    (void)db_;
    (void)base_url_;
    return ShareResult<CreateShareOutput>::fail(ShareError::InternalError,
                                                "TODO: Part 4 - createShare not implemented yet");
}

ShareResult<std::vector<ShareListItem>> ShareService::listShares(
    const std::string& /*owner_username*/) const {
    // TODO: Part 4 - SELECT share_links owned by owner_username.
    return ShareResult<std::vector<ShareListItem>>::fail(
        ShareError::InternalError, "TODO: Part 4 - listShares not implemented yet");
}

ShareResult<AccessShareOutput> ShareService::accessShare(
    const std::string& /*share_id*/,
    const std::optional<Session>& /*session*/,
    std::int64_t /*now_unix*/) {
    // TODO: Part 4 - check require_auth, atomic UPDATE expires_at/max_views, lazy cleanup (410 Gone).
    return ShareResult<AccessShareOutput>::fail(ShareError::InternalError,
                                                "TODO: Part 4 - accessShare not implemented yet");
}

ShareResult<bool> ShareService::revokeShare(const std::string& /*owner_username*/,
                                            const std::string& /*share_id*/,
                                            std::int64_t /*now_unix*/) {
    // TODO: Part 4 - verify ownership and mark row as REVOKED.
    return ShareResult<bool>::fail(ShareError::InternalError,
                                   "TODO: Part 4 - revokeShare not implemented yet");
}

std::size_t ShareService::cleanupExpired(std::int64_t /*now_unix*/) {
    // TODO: Part 4 - mark/delete expired or exhausted rows in `share_links`.
    return 0;
}

}  // namespace secnote::server
