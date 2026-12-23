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

    // Validate chính sách, kiểm tra quyền sở hữu note, ký HMAC, lưu blob ciphertext và ghi DB.
    ShareResult<CreateShareOutput> createShare(const std::string& owner_id,
                                               const CreateShareInput& input);

    // Trả danh sách các liên kết chia sẻ của owner_id (không kèm dữ liệu nhạy cảm).
    ShareResult<std::vector<ShareListItem>> listShares(
        const std::string& owner_id,
        std::optional<ShareStatus> status_filter = std::nullopt,
        std::optional<std::string> note_id_filter = std::nullopt) const;

    // Trả metadata tối thiểu (mode, require_auth, active, expires_at) mà KHÔNG tăng current_views.
    ShareResult<ShareMetaOutput> getShareMeta(const std::string& share_id,
                                              std::int64_t exp_param,
                                              const std::string& sig_param) const;

    // Xác thực chữ ký + quyền truy cập, trừ lượt nguyên tử, đọc blob hoặc lazy cleanup (410 Gone).
    ShareResult<AccessShareOutput> accessShare(const std::string& share_id,
                                               std::int64_t exp_param,
                                               const std::string& sig_param,
                                               const std::optional<AuthContext>& auth_ctx);

    // Chủ sở hữu thu hồi liên kết, xóa ngay file share_ciphertext và đánh dấu PURGED.
    ShareResult<bool> revokeShare(const std::string& owner_id, const std::string& share_id);

    // Quét và xóa toàn bộ file chia sẻ hết hạn/hết lượt/thu hồi (và note gốc nếu auto_delete_note=1).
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
