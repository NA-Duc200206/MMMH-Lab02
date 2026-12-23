#include "server/access_control/share_service.h"

#include <utility>

namespace secnote::server {

ShareService::ShareService(Database& db, NoteService& note_service, std::string base_url)
    : db_(db), note_service_(note_service), base_url_(std::move(base_url)) {}

ShareResult<CreateShareOutput> ShareService::createShare(const std::string& /*owner_id*/,
                                                         const CreateShareInput& /*input*/,
                                                         std::int64_t /*now_unix*/) {
    // TODO: Part 4 - validate ttl/max_views, check note_service_.isOwner(),
    // generate 128-bit CSPRNG share_id, INSERT into `share_links`.
    (void)db_;
    (void)note_service_;
    (void)base_url_;
    return ShareResult<CreateShareOutput>::fail(ShareError::InternalError,
                                                "TODO: Part 4 - createShare not implemented yet");
}

ShareResult<std::vector<ShareListItem>> ShareService::listShares(
    const std::string& /*owner_id*/) const {
    // TODO: Part 4 - SELECT share_links rows owned by owner_id.
    return ShareResult<std::vector<ShareListItem>>::fail(
        ShareError::InternalError, "TODO: Part 4 - listShares not implemented yet");
}

ShareResult<AccessShareOutput> ShareService::accessShare(
    const std::string& /*share_id*/,
    const std::optional<AuthContext>& /*auth_ctx*/,
    std::int64_t /*now_unix*/) {
    // TODO: Part 4 - check require_auth, run atomic conditional UPDATE for expires_at/max_views,
    // return encrypted note blob or mark expired/exhausted and return 410 Gone.
    return ShareResult<AccessShareOutput>::fail(ShareError::InternalError,
                                                "TODO: Part 4 - accessShare not implemented yet");
}

ShareResult<bool> ShareService::revokeShare(const std::string& /*owner_id*/,
                                            const std::string& /*share_id*/,
                                            std::int64_t /*now_unix*/) {
    // TODO: Part 4 - verify ownership and mark row as REVOKED with revoked_at = now_unix.
    return ShareResult<bool>::fail(ShareError::InternalError,
                                   "TODO: Part 4 - revokeShare not implemented yet");
}

std::size_t ShareService::cleanupExpired(std::int64_t /*now_unix*/) {
    // TODO: Part 4 - update/delete expired or exhausted rows in `share_links`.
    return 0;
}

}  // namespace secnote::server
