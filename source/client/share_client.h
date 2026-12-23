#pragma once

#include "client/api_client.h"

#include <cstdint>
#include <optional>
#include <string>

namespace secnote::client {

// Tùy chọn tạo URL chia sẻ tạm thời.
struct CreateShareOptions {
    std::string note_id;
    std::int64_t ttl_seconds = 3600;
    std::int64_t max_views = 0;  // 0 = không giới hạn số lượt xem.
    bool require_auth = false;
};

// TODO: Part 4 - Tạo, liệt kê, thu hồi và mở URL chia sẻ tạm thời phía client.
class ShareClient {
public:
    explicit ShareClient(const ApiClient& api);

    // Gọi POST /api/v1/shares tạo URL nền rồi ghép #k=<key_b64url> cục bộ ở client.
    std::optional<std::string> createShareLink(const std::string& token,
                                               const CreateShareOptions& options,
                                               const std::string& key_b64url,
                                               std::string* error_out = nullptr) const;

    // Gọi GET /api/v1/shares liệt kê các URL chia sẻ do user hiện tại tạo.
    ApiResponse listShareLinks(const std::string& token) const;

    // Gọi DELETE /api/v1/shares/:share_id để thu hồi liên kết chia sẻ.
    ApiResponse revokeShareLink(const std::string& token, const std::string& share_id) const;

    // Tách #k= cục bộ, gọi GET bằng URL đã cắt fragment, xác thực GCM tag và giải mã ra output_path.
    bool openShareUrl(const std::string& full_url,
                      const std::string& output_path,
                      const std::optional<std::string>& token = std::nullopt,
                      std::string* error_out = nullptr) const;

private:
    const ApiClient& api_;
};

}  // namespace secnote::client
