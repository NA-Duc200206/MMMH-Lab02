#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace secnote::server {

// Trạng thái vòng đời của một liên kết URL tạm thời.
enum class ShareStatus {
    Active,     // Còn hiệu lực, truy cập được.
    Expired,    // Đã quá expires_at.
    Exhausted,  // Đã dùng hết max_views.
    Revoked,    // Đã bị chủ sở hữu thu hồi.
};

// Mã lỗi nghiệp vụ của Phần 4 để route ánh xạ sang HTTP status (400/401/403/404/410/500).
enum class ShareError {
    None,
    InvalidInput,
    Unauthorized,
    Forbidden,
    NotFound,
    GoneExpired,
    GoneExhausted,
    GoneRevoked,
    InternalError,
};

inline std::string_view toString(ShareStatus status) {
    switch (status) {
        case ShareStatus::Active:
            return "ACTIVE";
        case ShareStatus::Expired:
            return "EXPIRED";
        case ShareStatus::Exhausted:
            return "EXHAUSTED";
        case ShareStatus::Revoked:
            return "REVOKED";
    }
    return "EXPIRED";
}

inline std::optional<ShareStatus> parseShareStatus(std::string_view value) {
    if (value == "ACTIVE") return ShareStatus::Active;
    if (value == "EXPIRED") return ShareStatus::Expired;
    if (value == "EXHAUSTED") return ShareStatus::Exhausted;
    if (value == "REVOKED") return ShareStatus::Revoked;
    return std::nullopt;
}

// Bản ghi đầy đủ trong bảng `share_links`.
struct ShareLinkRecord {
    std::string share_id;
    std::string note_id;
    std::string owner_id;
    std::int64_t expires_at = 0;
    std::int64_t max_views = 0;  // 0 = không giới hạn số lượt xem.
    std::int64_t current_views = 0;
    bool require_auth = false;
    ShareStatus status = ShareStatus::Active;
    std::int64_t created_at = 0;
    std::optional<std::int64_t> revoked_at;
    std::optional<std::int64_t> last_accessed_at;
};

// Dữ liệu đầu vào khi tạo URL chia sẻ tạm thời.
struct CreateShareInput {
    std::string note_id;
    std::int64_t ttl_seconds = 0;
    std::int64_t max_views = 0;
    bool require_auth = false;
};

// Kết quả trả về sau khi tạo URL tạm thời (client tự ghép #k=<note_key> cục bộ).
struct CreateShareOutput {
    std::string share_id;
    std::int64_t expires_at = 0;
    std::int64_t max_views = 0;
    bool require_auth = false;
    std::string share_url_base;
};

// Dữ liệu ghi chú mã hóa trả về khi mở URL hợp lệ.
struct AccessShareOutput {
    std::string share_id;
    std::string note_id;
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> iv;
    std::vector<std::uint8_t> auth_tag;
    std::optional<std::int64_t> remaining_views;
};

// Thông tin tóm tắt một liên kết khi liệt kê.
struct ShareListItem {
    std::string share_id;
    std::string note_id;
    ShareStatus status = ShareStatus::Active;
    std::int64_t expires_at = 0;
    std::int64_t max_views = 0;
    std::int64_t current_views = 0;
    bool require_auth = false;
    std::int64_t created_at = 0;
};

// Wrapper kết quả nghiệp vụ kèm mã lỗi và thông điệp.
template <typename T>
struct ShareResult {
    ShareError error = ShareError::None;
    std::string message;
    std::optional<T> value;

    bool ok() const { return error == ShareError::None && value.has_value(); }

    static ShareResult success(T v) {
        ShareResult r;
        r.error = ShareError::None;
        r.value = std::move(v);
        return r;
    }

    static ShareResult fail(ShareError err, std::string msg) {
        ShareResult r;
        r.error = err;
        r.message = std::move(msg);
        return r;
    }
};

}  // namespace secnote::server
