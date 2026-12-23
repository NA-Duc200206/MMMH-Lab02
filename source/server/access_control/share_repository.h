#pragma once

#include "server/access_control/share_policy.h"
#include "server/db/database.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace secnote::server {

enum class ConsumeOutcome {
    Consumed,
    NotFound,
    NotActiveOrExpired,
    Error,
};

// TODO: Part 4 - Phase 3: implement SQLite CRUD & atomicTryConsume().
class ShareRepository {
public:
    explicit ShareRepository(Database& db);

    // Ghi một bản ghi liên kết chia sẻ mới vào bảng `share_links`.
    bool insert(const ShareLinkRecord& record);
    // Tìm metadata liên kết chia sẻ theo share_id (trả nullopt nếu không tồn tại).
    std::optional<ShareLinkRecord> findById(const std::string& share_id) const;
    // Liệt kê các liên kết do owner_id tạo (có thể lọc theo status hoặc note_id).
    std::vector<ShareListItem> listByOwner(const std::string& owner_id,
                                           std::optional<ShareStatus> status_filter = std::nullopt,
                                           std::optional<std::string> note_id_filter = std::nullopt) const;

    // UPDATE có điều kiện nguyên tử: kiểm tra hạn + max_views và tăng current_views (chống race condition).
    ConsumeOutcome atomicTryConsume(const std::string& share_id,
                                    std::int64_t now_unix,
                                    ShareLinkRecord& consumed_out);

    // Đánh dấu liên kết sang REVOKED và ghi thời gian thu hồi (chỉ đúng chủ sở hữu).
    bool markRevoked(const std::string& share_id, const std::string& owner_id, std::int64_t now_unix);
    // Đánh dấu PURGED và xóa đường dẫn file ciphertext sau khi đã xóa file vật lý trên đĩa.
    bool markPurged(const std::string& share_id);
    // Tìm mọi liên kết đã hết hạn/hết lượt/bị thu hồi cần được dọn dẹp.
    std::vector<ShareLinkRecord> findCandidatesForPurge(std::int64_t now_unix) const;

private:
    Database& db_;
};

}  // namespace secnote::server
