#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace secnote::client {

struct ApiResponse {
    long status_code = 0;
    std::string body;
    std::string error_message;

    bool transportOk() const { return error_message.empty(); }
};

class ApiClient {
public:
    explicit ApiClient(std::string base_url = "http://127.0.0.1:8080");

    const std::string& baseUrl() const { return base_url_; }

    ApiResponse get(std::string_view url_or_path,
                    const std::optional<std::string>& bearer_token = std::nullopt) const;

    ApiResponse post(std::string_view url_or_path,
                     std::string_view json_body,
                     const std::optional<std::string>& bearer_token = std::nullopt) const;

    ApiResponse put(std::string_view url_or_path,
                    std::string_view json_body,
                    const std::optional<std::string>& bearer_token = std::nullopt) const;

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
