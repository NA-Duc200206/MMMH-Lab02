#pragma once

#include <microhttpd.h>
#include <nlohmann/json.hpp>

#include <cctype>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

// Không gian tên chứa tầng HTTP dùng chung (request/response, bộ định tuyến và HTTP server dựa trên libmicrohttpd).
namespace secnote::http {

// Biểu diễn một yêu cầu HTTP đã parse gồm phương thức, đường dẫn, query, header, path_params và body.
struct HttpRequest {
    std::string method;
    std::string path;
    std::string raw_query;
    std::string body;
    std::unordered_map<std::string, std::string> path_params;
    std::unordered_map<std::string, std::string> query_params;
    std::unordered_map<std::string, std::string> headers;

    // Tìm HTTP header không phân biệt hoa/thường.
    std::optional<std::string> getHeaderCaseInsensitive(std::string_view name) const {
        auto toLower = [](std::string_view s) {
            std::string out;
            out.reserve(s.size());
            for (unsigned char c : s) out.push_back(static_cast<char>(std::tolower(c)));
            return out;
        };
        const std::string target = toLower(name);
        for (const auto& kv : headers) {
            if (toLower(kv.first) == target) return kv.second;
        }
        return std::nullopt;
    }

    // Tách JWT từ header "Authorization: Bearer <token>".
    std::optional<std::string> getBearerToken() const {
        const auto auth = getHeaderCaseInsensitive("Authorization");
        if (!auth.has_value()) return std::nullopt;
        constexpr std::string_view kPrefix = "Bearer ";
        if (auth->size() <= kPrefix.size() ||
            std::string_view(*auth).substr(0, kPrefix.size()) != kPrefix) {
            return std::nullopt;
        }
        return auth->substr(kPrefix.size());
    }
};

// Biểu diễn phản hồi HTTP gồm mã trạng thái, header và nội dung body trả về cho client.
struct HttpResponse {
    int status = 200;
    std::unordered_map<std::string, std::string> headers;
    std::string body;

    // Tạo HTTP response dạng JSON với Content-Type application/json; charset=utf-8.
    static HttpResponse json(int status_code, const nlohmann::json& payload) {
        HttpResponse resp;
        resp.status = status_code;
        resp.headers["Content-Type"] = "application/json; charset=utf-8";
        resp.body = payload.dump();
        return resp;
    }

    // Tạo HTTP response lỗi chuẩn hóa dạng `{"error": {"code": ..., "message": ...}}`.
    static HttpResponse error(int status_code,
                              std::string_view code,
                              std::string_view message) {
        return json(status_code,
                    nlohmann::json{{"error", {{"code", code}, {"message", message}}}});
    }
};

// Kiểu hàm xử lý một route HTTP: nhận HttpRequest và trả HttpResponse.
using HttpHandler = std::function<HttpResponse(const HttpRequest&)>;

// Bộ định tuyến ánh xạ (HTTP method, đường dẫn mẫu có `:param`) tới hàm xử lý tương ứng.
class HttpRouter {
public:
    // Đăng ký route mới cho HTTP `method` và đường dẫn mẫu `pattern` (hỗ trợ tham số `:name`).
    void addRoute(std::string method, std::string pattern, HttpHandler handler);
    // Đăng ký route xử lý yêu cầu GET.
    void get(std::string pattern, HttpHandler handler);
    // Đăng ký route xử lý yêu cầu POST.
    void post(std::string pattern, HttpHandler handler);
    // Đăng ký route xử lý yêu cầu PUT.
    void put(std::string pattern, HttpHandler handler);
    // Đăng ký route xử lý yêu cầu DELETE.
    void del(std::string pattern, HttpHandler handler);

    // Khớp request với route phù hợp (ưu tiên route tĩnh trước route có `:param`), trả 404 nếu không tìm thấy.
    HttpResponse dispatch(HttpRequest request) const;
    // Tách chuỗi query string `?a=1&b=2` thành bản đồ key -> value.
    static std::unordered_map<std::string, std::string> parseQueryString(std::string_view query);

private:
    // Một bản ghi route đã tách segment sẵn để tăng tốc khớp đường dẫn.
    struct RouteEntry {
        std::string method;
        std::string pattern;
        std::vector<std::string> segments;
        bool has_params = false;
        HttpHandler handler;
    };

    // Tách đường dẫn URL thành danh sách segment phân cách bởi '/'.
    static std::vector<std::string> splitPath(std::string_view path);
    // So khớp từng segment giữa mẫu route và URL thực tế, trích xuất giá trị `:param` vào `params_out`.
    static bool matchSegments(const std::vector<std::string>& pattern_segments,
                              const std::vector<std::string>& path_segments,
                              std::unordered_map<std::string, std::string>& params_out);

    std::vector<RouteEntry> routes_;
};

// Vòng đời HTTP server lắng nghe trên `host:port` bằng libmicrohttpd và chuyển request cho HttpRouter.
class HttpServer {
public:
    // Khởi tạo HTTP server dựa trên libmicrohttpd gắn với địa chỉ `host:port` và bộ định tuyến `router`.
    HttpServer(std::string host, std::uint16_t port, const HttpRouter& router);
    // Tự động dừng server nếu vẫn đang chạy khi hủy đối tượng.
    ~HttpServer();

    HttpServer(const HttpServer&) = delete;
    HttpServer& operator=(const HttpServer&) = delete;

    // Bắt đầu lắng nghe kết nối HTTP trên luồng nền; trả false nếu bind/start thất bại.
    bool start();
    // Dừng daemon libmicrohttpd và giải phóng socket.
    void stop();
    // Kiểm tra server có đang chạy hay không.
    bool isRunning() const { return daemon_ != nullptr; }

private:
    std::string host_;
    std::uint16_t port_ = 0;
    const HttpRouter& router_;
    MHD_Daemon* daemon_ = nullptr;
};

}  // namespace secnote::http
