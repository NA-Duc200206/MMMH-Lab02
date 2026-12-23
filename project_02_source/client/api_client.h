#pragma once

#include <optional>
#include <string>
#include <string_view>

// Không gian tên chứa HTTP client phía client (libcurl) dùng gọi REST API của SecNote server.
namespace secnote::http {

// Kết quả trả về từ một lời gọi HTTP của ApiClient gồm mã trạng thái, body và lỗi tầng truyền tải (nếu có).
struct ApiResponse {
    long status_code = 0;
    std::string body;
    std::string error_message;

    bool transportOk() const { return error_message.empty(); }
};

// HTTP client gọn nhẹ dựa trên libcurl, luôn tự cắt fragment `#...` trước khi gửi request (Zero-Knowledge).
class ApiClient {
public:
    // Khởi tạo HTTP client dựa trên libcurl trỏ tới `base_url` (tự bỏ dấu '/' thừa ở cuối).
    explicit ApiClient(std::string base_url = "http://127.0.0.1:8080");

    // Trả về URL gốc của server mà client đang cấu hình.
    const std::string& baseUrl() const { return base_url_; }

    // Gửi yêu cầu HTTP GET tới `url_or_path` (tự cắt #fragment), đính kèm Bearer token nếu có.
    ApiResponse get(std::string_view url_or_path,
                    const std::optional<std::string>& bearer_token = std::nullopt) const;
    // Gửi yêu cầu HTTP POST với thân JSON `json_body` tới `url_or_path`.
    ApiResponse post(std::string_view url_or_path,
                     std::string_view json_body,
                     const std::optional<std::string>& bearer_token = std::nullopt) const;
    // Gửi yêu cầu HTTP PUT với thân JSON `json_body` tới `url_or_path`.
    ApiResponse put(std::string_view url_or_path,
                    std::string_view json_body,
                    const std::optional<std::string>& bearer_token = std::nullopt) const;
    // Gửi yêu cầu HTTP DELETE tới `url_or_path`, đính kèm Bearer token nếu có.
    ApiResponse del(std::string_view url_or_path,
                    const std::optional<std::string>& bearer_token = std::nullopt) const;

private:
    // Thực thi yêu cầu HTTP tổng quát qua libcurl, thiết lập header JSON/Authorization và thu nhận mã trạng thái + body.
    ApiResponse request(std::string_view method,
                        std::string_view url_or_path,
                        std::string_view json_body,
                        const std::optional<std::string>& bearer_token) const;

    // Cắt bỏ fragment `#...` (Zero-Knowledge) và ghép `base_url_` nếu đầu vào là đường dẫn tương đối.
    std::string resolveAndStripUrl(std::string_view url_or_path) const;

    std::string base_url_;
};

}  // namespace secnote::http
