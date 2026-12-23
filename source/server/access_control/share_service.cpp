#include "server/access_control/share_service.h"

#include <utility>

namespace secnote::server {

ShareService::ShareService(ShareRepository& repository,
                           const ShareCrypto& crypto,
                           INoteOwnershipChecker& note_checker,
                           const common::IClock& clock,
                           std::filesystem::path storage_dir,
                           std::string base_url)
    : repository_(repository),
      crypto_(crypto),
      note_checker_(note_checker),
      clock_(clock),
      storage_dir_(std::move(storage_dir)),
      base_url_(std::move(base_url)) {}

ShareResult<CreateShareOutput> ShareService::createShare(const std::string& /*owner_id*/,
                                                         const CreateShareInput& /*input*/) {
    // TODO: Part 4 - Phase 3: validate input, check ownership, sign HMAC, persist blob & row.
    (void)repository_;
    (void)crypto_;
    (void)note_checker_;
    (void)clock_;
    (void)storage_dir_;
    (void)base_url_;
    return ShareResult<CreateShareOutput>::fail(ShareError::InternalError,
                                                "TODO: Part 4 - createShare not implemented yet");
}

ShareResult<std::vector<ShareListItem>> ShareService::listShares(
    const std::string& /*owner_id*/,
    std::optional<ShareStatus> /*status_filter*/,
    std::optional<std::string> /*note_id_filter*/) const {
    // TODO: Part 4 - Phase 3.
    return ShareResult<std::vector<ShareListItem>>::fail(
        ShareError::InternalError, "TODO: Part 4 - listShares not implemented yet");
}

ShareResult<ShareMetaOutput> ShareService::getShareMeta(const std::string& /*share_id*/,
                                                        std::int64_t /*exp_param*/,
                                                        const std::string& /*sig_param*/) const {
    // TODO: Part 4 - Phase 3.
    return ShareResult<ShareMetaOutput>::fail(ShareError::InternalError,
                                              "TODO: Part 4 - getShareMeta not implemented yet");
}

ShareResult<AccessShareOutput> ShareService::accessShare(
    const std::string& /*share_id*/,
    std::int64_t /*exp_param*/,
    const std::string& /*sig_param*/,
    const std::optional<AuthContext>& /*auth_ctx*/) {
    // TODO: Part 4 - Phase 3: verify HMAC, auth policy, atomicTryConsume, lazy cleanup.
    return ShareResult<AccessShareOutput>::fail(ShareError::InternalError,
                                                "TODO: Part 4 - accessShare not implemented yet");
}

ShareResult<bool> ShareService::revokeShare(const std::string& /*owner_id*/,
                                            const std::string& /*share_id*/) {
    // TODO: Part 4 - Phase 3: verify ownership, mark revoked, delete ciphertext, mark purged.
    return ShareResult<bool>::fail(ShareError::InternalError,
                                   "TODO: Part 4 - revokeShare not implemented yet");
}

std::size_t ShareService::purgeExpired() {
    // TODO: Part 4 - Phase 3: remove expired/exhausted/revoked blobs & handle auto_delete_note.
    return 0;
}

}  // namespace secnote::server
