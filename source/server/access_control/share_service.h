#pragma once

#include "common/clock.h"
#include "server/access_control/share_crypto.h"
#include "server/access_control/share_policy.h"
#include "server/access_control/share_repository.h"
#include "server/auth/auth_types.h"
#include "server/notes/note_types.h"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace secnote::server {

// TODO: Part 4 - Phase 3: implement create/list/meta/access/revoke/purgeExpired & lazy cleanup.
class ShareService {
public:
    ShareService(ShareRepository& repository,
                 const ShareCrypto& crypto,
                 INoteOwnershipChecker& note_checker,
                 const common::IClock& clock,
                 std::filesystem::path storage_dir,
                 std::string base_url);

    ShareResult<CreateShareOutput> createShare(const std::string& owner_id,
                                               const CreateShareInput& input);

    ShareResult<std::vector<ShareListItem>> listShares(
        const std::string& owner_id,
        std::optional<ShareStatus> status_filter = std::nullopt,
        std::optional<std::string> note_id_filter = std::nullopt) const;

    ShareResult<ShareMetaOutput> getShareMeta(const std::string& share_id,
                                              std::int64_t exp_param,
                                              const std::string& sig_param) const;

    ShareResult<AccessShareOutput> accessShare(const std::string& share_id,
                                               std::int64_t exp_param,
                                               const std::string& sig_param,
                                               const std::optional<AuthContext>& auth_ctx);

    ShareResult<bool> revokeShare(const std::string& owner_id, const std::string& share_id);

    // Purges expired/exhausted/revoked share ciphertexts (and auto_delete_note if flagged).
    std::size_t purgeExpired();

private:
    ShareRepository& repository_;
    const ShareCrypto& crypto_;
    INoteOwnershipChecker& note_checker_;
    const common::IClock& clock_;
    std::filesystem::path storage_dir_;
    std::string base_url_;
};

}  // namespace secnote::server
