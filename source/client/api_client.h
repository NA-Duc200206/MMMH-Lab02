#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace secnote::client {

struct ApiResponse {
    long status_code = 0;
    std::string body;
    std::string error_message;

    // Trả true nếu kết nối mạng thành công (không lỗi libcurl); vẫn cần kiểm tra status_code.
    bool transportOk() const { return error_message.empty(); }
};

class ApiClient {
public:
    // Khởi tạo HTTP client trỏ tới base_url (tự động bỏ dấu '/' ở cuối).
    explicit ApiClient(std::string base_url = "http://127.0.0.1:8080");

    // Trả địa chỉ base_url đang sử dụng.
    const std::string& baseUrl() const { return base_url_; }

    // Gửi request GET (tự gắn Bearer JWT nếu có và cắt bỏ #fragment trước khi gửi).
    ApiResponse get(std::string_view url_or_path,
                    const std::optional<std::string>& bearer_token = std::nullopt) const;

    // Gửi request POST kèm body JSON (tự gắn Content-Type, Bearer JWT và cắt #fragment).
    ApiResponse post(std::string_view url_or_path,
                     std::string_view json_body,
                     const std::optional<std::string>& bearer_token = std::nullopt) const;

    // Gửi request PUT kèm body JSON (tự gắn Content-Type, Bearer JWT và cắt #fragment).
    ApiResponse put(std::string_view url_or_path,
                    std::string_view json_body,
                    const std::optional<std::string>& bearer_token = std::nullopt) const;

    // Gửi request DELETE (tự gắn Bearer JWT nếu có và cắt bỏ #fragment).
    ApiResponse del(std::string_view url_or_path,
                    const std::optional<std::string>& bearer_token = std::nullopt) const;

private:
    ApiResponse request(std::string_view method,
                        std::string_view url_or_path,
                        std::string_view json_body,
                        const std::optional<std::string>& bearer_token) const;

    std::string resolveAndStripUrl(std::string_view url_or_path) const;

    std::string base_url_;
};

}  // namespace secnote::client
