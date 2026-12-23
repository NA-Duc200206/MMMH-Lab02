#pragma once

#include "common/config.h"
#include "server/access_control/share_policy.h"
#include "server/auth/auth_types.h"
#include "server/db/database.h"
#include "server/notes/note_service.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace secnote::server {

// TODO: Part 4 - Gộp CRUD SQLite `share_links`, sinh share_id 128-bit CSPRNG,
// atomic UPDATE chống race condition max_views và lazy cleanup khi hết hạn.
class ShareService {
public:
    ShareService(Database& db, NoteService& note_service, std::string base_url);

    // Validate TTL/max_views, kiểm tra owner_id sở hữu note_id, sinh share_id 128-bit, lưu DB.
    ShareResult<CreateShareOutput> createShare(
        const std::string& owner_id,
        const CreateShareInput& input,
        std::int64_t now_unix = common::currentUnixSeconds());

    // Liệt kê các liên kết chia sẻ do owner_id tạo.
    ShareResult<std::vector<ShareListItem>> listShares(const std::string& owner_id) const;

    // Kiểm tra require_auth, atomic UPDATE hạn/lượt xem, đọc blob ghi chú hoặc đánh dấu hết hạn (410).
    ShareResult<AccessShareOutput> accessShare(
        const std::string& share_id,
        const std::optional<AuthContext>& auth_ctx,
        std::int64_t now_unix = common::currentUnixSeconds());

    // Chủ sở hữu thu hồi liên kết (chuyển trạng thái sang REVOKED).
    ShareResult<bool> revokeShare(
        const std::string& owner_id,
        const std::string& share_id,
        std::int64_t now_unix = common::currentUnixSeconds());

    // Dọn các bản ghi share_links đã hết hạn / hết lượt / thu hồi; trả số bản ghi đã xử lý.
    std::size_t cleanupExpired(std::int64_t now_unix = common::currentUnixSeconds());

private:
    Database& db_;
    NoteService& note_service_;
    std::string base_url_;
};

}  // namespace secnote::server
