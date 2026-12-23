#include "server/access_control/share_repository.h"

namespace secnote::server {

ShareRepository::ShareRepository(Database& db) : db_(db) {}

bool ShareRepository::insert(const ShareLinkRecord& /*record*/) {
    // TODO: Part 4 - Phase 3: INSERT row into share_links.
    (void)db_;
    return false;
}

std::optional<ShareLinkRecord> ShareRepository::findById(const std::string& /*share_id*/) const {
    // TODO: Part 4 - Phase 3: SELECT share_links row by share_id.
    return std::nullopt;
}

std::vector<ShareListItem> ShareRepository::listByOwner(
    const std::string& /*owner_id*/,
    std::optional<ShareStatus> /*status_filter*/,
    std::optional<std::string> /*note_id_filter*/) const {
    // TODO: Part 4 - Phase 3: SELECT share_links owned by owner_id.
    return {};
}

ConsumeOutcome ShareRepository::atomicTryConsume(const std::string& /*share_id*/,
                                                 std::int64_t /*now_unix*/,
                                                 ShareLinkRecord& /*consumed_out*/) {
    // TODO: Part 4 - Phase 3: atomic conditional UPDATE checking status, revoked_at, expires_at, max_views.
    return ConsumeOutcome::Error;
}

bool ShareRepository::markRevoked(const std::string& /*share_id*/,
                                  const std::string& /*owner_id*/,
                                  std::int64_t /*now_unix*/) {
    // TODO: Part 4 - Phase 3: UPDATE share_links SET status='REVOKED', revoked_at=?1.
    return false;
}

bool ShareRepository::markPurged(const std::string& /*share_id*/) {
    // TODO: Part 4 - Phase 3: UPDATE share_links SET status='PURGED', share_ciphertext_path=NULL.
    return false;
}

std::vector<ShareLinkRecord> ShareRepository::findCandidatesForPurge(std::int64_t /*now_unix*/) const {
    // TODO: Part 4 - Phase 3: SELECT rows in EXPIRED/EXHAUSTED/REVOKED or ACTIVE with expires_at <= now.
    return {};
}

}  // namespace secnote::server
