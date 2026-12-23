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
    std::optional<std::string> key_b64url;
};

// TODO: Part 4 - Ghép URL công khai: <base_url>/api/v1/shares/<share_id>?exp=<expires_at>
std::string buildShareUrlBase(std::string_view base_url,
                              std::string_view share_id,
                              std::int64_t expires_at);

// TODO: Part 4 - Gắn URL fragment Zero-Knowledge ở client: #k=<key_b64url>
std::string appendKeyFragment(std::string_view share_url_base,
                              std::string_view key_b64url);

// TODO: Part 4 - Cắt bỏ toàn bộ phần từ dấu '#' để khóa không bao giờ gửi lên server.
std::string stripFragment(std::string_view full_url);

// TODO: Part 4 - Kiểm tra định dạng và tách URL tạm thời; trả nullopt nếu sai chuẩn.
std::optional<ShareUrlParts> parseShareUrl(std::string_view full_url);

}  // namespace secnote::common
