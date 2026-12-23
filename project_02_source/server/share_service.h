#pragma once

#include "auth_service.h"
#include "server/note_store.h"
#include "server/server_db.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Không gian tên chứa dịch vụ chia sẻ URL tạm thời Zero-Knowledge và các cấu trúc dữ liệu liên quan.
namespace secnote::server {

// Trạng thái vòng đời của URL chia sẻ tạm thời (Phần 4).
enum class ShareStatus { Active, Expired, Exhausted, Revoked };

// Mã lỗi nghiệp vụ của ShareService, được tầng routes ánh xạ sang mã trạng thái HTTP.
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

// Các thành phần đã tách và kiểm tra từ một URL chia sẻ Zero-Knowledge.
struct ShareUrlParts {
    std::string scheme;
    std::string host;
    std::uint16_t port = 0;
    std::string share_id;
    std::int64_t expires_at = 0;
    std::optional<std::string> key_b64url;
};

// Tham số đầu vào khi tạo liên kết chia sẻ mới (ID ghi chú, thời hạn TTL, số lượt tối đa, yêu cầu đăng nhập).
struct CreateShareInput {
    std::string note_id;
    std::int64_t ttl_seconds = 0;
    std::int64_t max_views = 0;  // 0 = không giới hạn số lượt xem.
    bool require_auth = false;
};

// Kết quả trả về sau khi tạo liên kết chia sẻ (chứa `share_url_base` chưa gồm khóa `#k=`).
struct CreateShareOutput {
    std::string share_id;
    std::int64_t expires_at = 0;
    std::int64_t max_views = 0;
    bool require_auth = false;
    std::string share_url_base;
};

// Dữ liệu ciphertext và số lượt còn lại trả về khi truy cập hợp lệ một liên kết chia sẻ (không gồm wrapped_key).
struct AccessShareOutput {
    std::string share_id;
    std::string note_id;
    std::vector<std::uint8_t> encrypted_meta;
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> iv;
    std::vector<std::uint8_t> auth_tag;
    std::optional<std::int64_t> remaining_views;
};

// Thông tin tóm tắt một liên kết chia sẻ hiển thị trong danh sách quản lý của chủ sở hữu.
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

// Kiểu kết quả chung cho các thao tác ShareService, chứa mã lỗi, thông điệp và giá trị trả về `T` (nếu thành công).
template <typename T>
struct ShareResult {
    ShareError error = ShareError::None;
    std::string message;
    std::optional<T> value;

    bool ok() const { return error == ShareError::None && value.has_value(); }
    static ShareResult success(T v) { return {ShareError::None, "", std::move(v)}; }
    static ShareResult fail(ShareError err, std::string msg) { return {err, std::move(msg), std::nullopt}; }
};

// Trả thời điểm hiện tại theo Unix timestamp (giây).
inline std::int64_t nowUnixSeconds() {
    const auto now = std::chrono::system_clock::now();
    return std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
}

// Tạo phần URL gốc không chứa khóa: `<base_url>/api/v1/shares/<share_id>?exp=<expires_at>`.
std::string buildShareUrlBase(std::string_view base_url,
                              std::string_view share_id,
                              std::int64_t expires_at);
// Gắn fragment khóa `#k=<key_b64url>` vào cuối URL chia sẻ (bỏ fragment cũ nếu đã có).
std::string appendKeyFragment(std::string_view share_url_base, std::string_view key_b64url);
// Cắt bỏ toàn bộ phần fragment bắt đầu từ dấu '#' để đảm bảo không gửi khóa lên server.
std::string stripFragment(std::string_view full_url);
// Phân tích và kiểm tra định dạng URL chia sẻ (scheme, host, port, share_id, exp, tùy chọn #k=); trả std::nullopt nếu sai.
std::optional<ShareUrlParts> parseShareUrl(std::string_view full_url);

// Quản lý URL tạm thời: sinh share_id 128-bit CSPRNG, CRUD `share_links`,
// atomic UPDATE chống race condition max_views và lazy cleanup khi hết hạn (410 Gone).
class ShareService {
public:
    static constexpr std::int64_t kMaxTtlSeconds = 30LL * 24 * 3600;

    // Khởi tạo ShareService với DB chung, NoteStore để đọc blob và `base_url` gốc của server.
    ShareService(ServerDb& db, NoteStore& note_store, std::string base_url);

    // Kiểm tra quyền sở hữu và tham số (TTL 1s..30 ngày, max_views >= 0), sinh share_id 128-bit và lưu vào `share_links`.
    ShareResult<CreateShareOutput> createShare(const std::string& owner_username,
                                               const CreateShareInput& input,
                                               std::int64_t now_unix = nowUnixSeconds());
    // Liệt kê mọi liên kết chia sẻ do `owner_username` tạo (mới nhất trước).
    ShareResult<std::vector<ShareListItem>> listShares(const std::string& owner_username) const;
    // Mở liên kết chia sẻ: kiểm tra `require_auth`, hết hạn (lazy), trạng thái thu hồi/hết lượt, trừ lượt nguyên tử và trả blob ciphertext.
    ShareResult<AccessShareOutput> accessShare(const std::string& share_id,
                                               const std::optional<Session>& session,
                                               std::int64_t now_unix = nowUnixSeconds());
    // Thu hồi một liên kết theo `share_id`, hoặc thu hồi toàn bộ liên kết ACTIVE nếu truyền `note_id` của chủ sở hữu.
    ShareResult<bool> revokeShare(const std::string& owner_username,
                                  const std::string& share_id_or_note_id,
                                  std::int64_t now_unix = nowUnixSeconds());
    // Xóa các bản ghi `share_links` đã hết hạn hoặc ở trạng thái EXPIRED/EXHAUSTED/REVOKED; trả số dòng đã xóa.
    std::size_t cleanupExpired(std::int64_t now_unix = nowUnixSeconds());

private:
    ServerDb& db_;
    NoteStore& note_store_;
    std::string base_url_;
};

}  // namespace secnote::server
