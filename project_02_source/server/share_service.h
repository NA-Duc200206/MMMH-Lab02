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

namespace secnote::server {

// Trạng thái vòng đời của URL chia sẻ tạm thời (Phần 4).
enum class ShareStatus { Active, Expired, Exhausted, Revoked };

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

struct ShareUrlParts {
    std::string scheme;
    std::string host;
    std::uint16_t port = 0;
    std::string share_id;
    std::int64_t expires_at = 0;
    std::optional<std::string> key_b64url;
};

struct CreateShareInput {
    std::string note_id;
    std::int64_t ttl_seconds = 0;
    std::int64_t max_views = 0;  // 0 = không giới hạn số lượt xem.
    bool require_auth = false;
};

struct CreateShareOutput {
    std::string share_id;
    std::int64_t expires_at = 0;
    std::int64_t max_views = 0;
    bool require_auth = false;
    std::string share_url_base;
};

struct AccessShareOutput {
    std::string share_id;
    std::string note_id;
    std::vector<std::uint8_t> encrypted_meta;
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> iv;
    std::vector<std::uint8_t> auth_tag;
    std::optional<std::int64_t> remaining_views;
};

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

template <typename T>
struct ShareResult {
    ShareError error = ShareError::None;
    std::string message;
    std::optional<T> value;

    bool ok() const { return error == ShareError::None && value.has_value(); }
    static ShareResult success(T v) { return {ShareError::None, "", std::move(v)}; }
    static ShareResult fail(ShareError err, std::string msg) { return {err, std::move(msg), std::nullopt}; }
};

inline std::int64_t nowUnixSeconds() {
    const auto now = std::chrono::system_clock::now();
    return std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
}

// Ghép/tách URL chia sẻ Zero-Knowledge (<base>/api/v1/shares/<id>?exp=...#k=...).
std::string buildShareUrlBase(std::string_view base_url,
                              std::string_view share_id,
                              std::int64_t expires_at);
std::string appendKeyFragment(std::string_view share_url_base, std::string_view key_b64url);
std::string stripFragment(std::string_view full_url);
std::optional<ShareUrlParts> parseShareUrl(std::string_view full_url);

// Quản lý URL tạm thời: sinh share_id 128-bit CSPRNG, CRUD `share_links`,
// atomic UPDATE chống race condition max_views và lazy cleanup khi hết hạn (410 Gone).
class ShareService {
public:
    static constexpr std::int64_t kMaxTtlSeconds = 30LL * 24 * 3600;

    ShareService(ServerDb& db, NoteStore& note_store, std::string base_url);

    ShareResult<CreateShareOutput> createShare(const std::string& owner_username,
                                               const CreateShareInput& input,
                                               std::int64_t now_unix = nowUnixSeconds());
    ShareResult<std::vector<ShareListItem>> listShares(const std::string& owner_username) const;
    ShareResult<AccessShareOutput> accessShare(const std::string& share_id,
                                               const std::optional<Session>& session,
                                               std::int64_t now_unix = nowUnixSeconds());
    ShareResult<bool> revokeShare(const std::string& owner_username,
                                  const std::string& share_id_or_note_id,
                                  std::int64_t now_unix = nowUnixSeconds());
    std::size_t cleanupExpired(std::int64_t now_unix = nowUnixSeconds());

private:
    ServerDb& db_;
    NoteStore& note_store_;
    std::string base_url_;
};

}  // namespace secnote::server
