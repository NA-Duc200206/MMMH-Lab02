#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace secnote::server {

enum class ShareMode {
    LinkKey,
    E2eeDh,
};

enum class ShareStatus {
    Active,
    Expired,
    Exhausted,
    Revoked,
    Purged,
};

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

inline std::string_view toString(ShareMode mode) {
    switch (mode) {
        case ShareMode::LinkKey:
            return "link_key";
        case ShareMode::E2eeDh:
            return "e2ee_dh";
    }
    return "link_key";
}

inline std::optional<ShareMode> parseShareMode(std::string_view value) {
    if (value == "link_key") return ShareMode::LinkKey;
    if (value == "e2ee_dh") return ShareMode::E2eeDh;
    return std::nullopt;
}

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
        case ShareStatus::Purged:
            return "PURGED";
    }
    return "PURGED";
}

inline std::optional<ShareStatus> parseShareStatus(std::string_view value) {
    if (value == "ACTIVE") return ShareStatus::Active;
    if (value == "EXPIRED") return ShareStatus::Expired;
    if (value == "EXHAUSTED") return ShareStatus::Exhausted;
    if (value == "REVOKED") return ShareStatus::Revoked;
    if (value == "PURGED") return ShareStatus::Purged;
    return std::nullopt;
}

struct ShareLinkRecord {
    std::string share_id;
    std::string note_id;
    std::string owner_id;
    ShareMode share_mode = ShareMode::LinkKey;
    std::optional<std::string> share_ciphertext_path;
    std::vector<std::uint8_t> iv;
    std::vector<std::uint8_t> auth_tag;
    std::vector<std::uint8_t> aad;
    std::int64_t expires_at = 0;
    std::int64_t max_views = 0;
    std::int64_t current_views = 0;
    bool require_auth = false;
    std::optional<std::string> allowed_user_id;
    bool auto_delete_note = false;
    std::string hmac_sig;
    ShareStatus status = ShareStatus::Active;
    std::vector<std::uint8_t> e2ee_wrapped_key;
    std::vector<std::uint8_t> e2ee_ephemeral_pub;
    std::int64_t created_at = 0;
    std::optional<std::int64_t> revoked_at;
    std::optional<std::int64_t> last_accessed_at;
};

struct CreateShareInput {
    std::string note_id;
    ShareMode share_mode = ShareMode::LinkKey;
    std::int64_t ttl_seconds = 0;
    std::int64_t max_views = 0;
    bool require_auth = false;
    std::optional<std::string> allowed_user_id;
    bool auto_delete_note = false;
    std::vector<std::uint8_t> share_ciphertext;
    std::vector<std::uint8_t> iv;
    std::vector<std::uint8_t> auth_tag;
    std::vector<std::uint8_t> aad;
    std::vector<std::uint8_t> e2ee_wrapped_key;
    std::vector<std::uint8_t> e2ee_ephemeral_pub;
};

struct CreateShareOutput {
    std::string share_id;
    std::int64_t expires_at = 0;
    std::int64_t max_views = 0;
    bool require_auth = false;
    std::string sig;
    std::string share_url_base;
};

struct ShareMetaOutput {
    ShareMode share_mode = ShareMode::LinkKey;
    bool require_auth = false;
    bool active = false;
    std::int64_t expires_at = 0;
};

struct AccessShareOutput {
    std::string share_id;
    ShareMode share_mode = ShareMode::LinkKey;
    std::vector<std::uint8_t> share_ciphertext;
    std::vector<std::uint8_t> iv;
    std::vector<std::uint8_t> auth_tag;
    std::vector<std::uint8_t> aad;
    std::vector<std::uint8_t> e2ee_wrapped_key;
    std::vector<std::uint8_t> e2ee_ephemeral_pub;
    std::optional<std::int64_t> remaining_views;
};

struct ShareListItem {
    std::string share_id;
    std::string note_id;
    ShareMode share_mode = ShareMode::LinkKey;
    ShareStatus status = ShareStatus::Active;
    std::int64_t expires_at = 0;
    std::int64_t max_views = 0;
    std::int64_t current_views = 0;
    bool require_auth = false;
    std::optional<std::string> allowed_user_id;
    bool auto_delete_note = false;
    std::int64_t created_at = 0;
};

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
