#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace secnote::common {

struct ShareUrlParts {
    std::string scheme;
    std::string host;
    std::uint16_t port = 0;
    std::string share_id;
    std::int64_t expires_at = 0;
    std::string sig;
    std::optional<std::string> share_key_b64url;
};

// Ghép phần URL công khai: <base_url>/api/v1/shares/<share_id>?exp=<expires_at>&sig=<sig>
std::string buildShareUrlBase(std::string_view base_url,
                              std::string_view share_id,
                              std::int64_t expires_at,
                              std::string_view sig);

// Gắn URL fragment Zero-Knowledge ở phía client: #k=<share_key_b64url>
std::string appendKeyFragment(std::string_view share_url_base,
                              std::string_view share_key_b64url);

// Cắt bỏ toàn bộ phần từ dấu '#' đầu tiên để khóa không bao giờ bị gửi lên server.
std::string stripFragment(std::string_view full_url);

// Kiểm tra định dạng và tách URL tạm thời thành các thành phần; trả nullopt nếu sai chuẩn.
std::optional<ShareUrlParts> parseShareUrl(std::string_view full_url);

}  // namespace secnote::common
