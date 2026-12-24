// ============================================================================
// File: api_client.cpp — Tầng giao tiếp HTTP phía Client (libcurl)
// Vai trò: Bao đóng các lời gọi GET/POST/PUT/DELETE tới REST API của server,
//          tự động gắn header JSON / Bearer JWT và cắt bỏ `#fragment` trước khi
//          gửi request để bảo vệ tính chất Zero-Knowledge của URL chia sẻ.
// ============================================================================
#include "client/api_client.h"

#include <curl/curl.h>

#include <mutex>
#include <string>
#include <utility>

namespace secnote::http {
namespace {

std::once_flag g_curl_init_flag;

// Khởi tạo libcurl toàn cục đúng một lần theo cơ chế thread-safe.
void ensureCurlInitialized() {
    std::call_once(g_curl_init_flag, []() { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

// Callback của libcurl nối dần dữ liệu response body nhận được vào std::string.
std::size_t writeCallback(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) {
    auto* body = static_cast<std::string*>(userdata);
    const std::size_t total = size * nmemb;
    body->append(ptr, total);
    return total;
}

}  // namespace

ApiClient::ApiClient(std::string base_url) : base_url_(std::move(base_url)) {
    while (!base_url_.empty() && base_url_.back() == '/') base_url_.pop_back();
    ensureCurlInitialized();
}

// ----------------------------------------------------------------------------
// resolveAndStripUrl
// - Cơ chế: Ghép `base_url_` nếu truyền đường dẫn tương đối và luôn cắt bỏ `#...`.
// - Bảo mật: Là lớp phòng vệ thứ 2 ở tầng transport đảm bảo khóa `#k=` không bao
//            giờ lọt ra khỏi máy client khi gửi HTTP request.
// ----------------------------------------------------------------------------
std::string ApiClient::resolveAndStripUrl(std::string_view url_or_path) const {
    // Luôn cắt URL fragment (#...) trước khi gửi qua HTTP (Zero-Knowledge).
    const std::size_t hash_pos = url_or_path.find('#');
    std::string clean(hash_pos == std::string_view::npos ? url_or_path
                                                         : url_or_path.substr(0, hash_pos));
    if (clean.rfind("http://", 0) == 0 || clean.rfind("https://", 0) == 0) {
        return clean;
    }
    if (!clean.empty() && clean.front() == '/') {
        return base_url_ + clean;
    }
    return base_url_ + "/" + clean;
}

ApiResponse ApiClient::get(std::string_view url_or_path,
                           const std::optional<std::string>& bearer_token) const {
    return request("GET", url_or_path, "", bearer_token);
}

ApiResponse ApiClient::post(std::string_view url_or_path,
                            std::string_view json_body,
                            const std::optional<std::string>& bearer_token) const {
    return request("POST", url_or_path, json_body, bearer_token);
}

ApiResponse ApiClient::put(std::string_view url_or_path,
                           std::string_view json_body,
                           const std::optional<std::string>& bearer_token) const {
    return request("PUT", url_or_path, json_body, bearer_token);
}

ApiResponse ApiClient::del(std::string_view url_or_path,
                           const std::optional<std::string>& bearer_token) const {
    return request("DELETE", url_or_path, "", bearer_token);
}

// ----------------------------------------------------------------------------
// request
// - Cơ chế: Khởi tạo `CURL*`, đặt URL đã cắt fragment, timeout 30s, header
//           `Content-Type: application/json` và `Authorization: Bearer <token>`.
// - Lưu ý: Luôn giải phóng `curl_slist` và `CURL*` trước khi trả `ApiResponse`.
// ----------------------------------------------------------------------------
ApiResponse ApiClient::request(std::string_view method,
                               std::string_view url_or_path,
                               std::string_view json_body,
                               const std::optional<std::string>& bearer_token) const {
    ApiResponse response;
    CURL* curl = curl_easy_init();
    if (curl == nullptr) {
        response.error_message = "curl_easy_init failed";
        return response;
    }

    const std::string full_url = resolveAndStripUrl(url_or_path);
    curl_easy_setopt(curl, CURLOPT_URL, full_url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, &writeCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response.body);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);

    struct curl_slist* headers = nullptr;
    if (!json_body.empty()) {
        headers = curl_slist_append(headers, "Content-Type: application/json");
    }
    std::string auth_header;
    if (bearer_token.has_value() && !bearer_token->empty()) {
        auth_header = "Authorization: Bearer " + *bearer_token;
        headers = curl_slist_append(headers, auth_header.c_str());
    }
    if (headers != nullptr) {
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    }

    // POST dùng CURLOPT_POST; các method khác (PUT/DELETE) dùng CURLOPT_CUSTOMREQUEST.
    std::string method_str(method);
    std::string body_copy(json_body);
    if (method_str == "POST") {
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body_copy.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body_copy.size()));
    } else if (method_str != "GET") {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method_str.c_str());
        if (!body_copy.empty()) {
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body_copy.c_str());
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body_copy.size()));
        }
    }

    const CURLcode rc = curl_easy_perform(curl);
    if (rc != CURLE_OK) {
        response.error_message = curl_easy_strerror(rc);
    } else {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response.status_code);
    }

    // Giải phóng danh sách header và handle CURL trước khi trả về.
    if (headers != nullptr) curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return response;
}

}  // namespace secnote::http
