#pragma once

#include "server/access_control/share_policy.h"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace secnote::server {

class ShareCrypto {
public:
    // Khởi tạo với khóa bí mật HMAC (>= 32 byte); tự xóa sạch khỏi RAM khi hủy.
    explicit ShareCrypto(std::vector<std::uint8_t> server_link_secret);
    ~ShareCrypto();

    ShareCrypto(const ShareCrypto&) = delete;
    ShareCrypto& operator=(const ShareCrypto&) = delete;

    ShareCrypto(ShareCrypto&& other) noexcept;
    ShareCrypto& operator=(ShareCrypto&& other) noexcept;

    // Sinh share_id ngẫu nhiên 128-bit (CSPRNG) mã hóa Base64URL (chống đoán ID).
    static std::string generateShareId();

    // Nối metadata liên kết thành chuỗi chuẩn hóa để làm đầu vào ký HMAC-SHA256.
    static std::string buildCanonicalPayload(std::string_view share_id,
                                             std::string_view note_id,
                                             std::int64_t expires_at,
                                             std::int64_t max_views,
                                             bool require_auth,
                                             std::string_view allowed_user_id,
                                             ShareMode share_mode);

    // Tính chữ ký HMAC-SHA256(server_link_secret_, canonical) trả về dạng Base64URL.
    std::string computeHmacSig(std::string_view canonical) const;

    // Xác thực chữ ký bằng so sánh constant-time (CRYPTO_memcmp) chống timing attack.
    bool verifyHmacSig(std::string_view canonical, std::string_view provided_sig) const;

private:
    std::vector<std::uint8_t> server_link_secret_;
};

}  // namespace secnote::server
