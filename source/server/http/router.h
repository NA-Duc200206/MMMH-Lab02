#pragma once

#include "server/http/http_types.h"

#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace secnote::server {

using HttpHandler = std::function<HttpResponse(const HttpRequest&)>;

class HttpRouter {
public:
    // Đăng ký handler cho HTTP method và pattern (hỗ trợ tham số động dạng ":param").
    void addRoute(std::string method, std::string pattern, HttpHandler handler);

    // Các hàm rút gọn đăng ký route theo method GET / POST / PUT / DELETE.
    void get(std::string pattern, HttpHandler handler);
    void post(std::string pattern, HttpHandler handler);
    void put(std::string pattern, HttpHandler handler);
    void del(std::string pattern, HttpHandler handler);

    // Tìm route khớp (ưu tiên route tĩnh trước :param), điền params và gọi handler (404 nếu không khớp).
    HttpResponse dispatch(HttpRequest request) const;

    // Tách chuỗi query string dạng "a=1&b=2" thành map key -> value.
    static std::unordered_map<std::string, std::string> parseQueryString(std::string_view query);

private:
    struct RouteEntry {
        std::string method;
        std::string pattern;
        std::vector<std::string> segments;
        bool has_params = false;
        HttpHandler handler;
    };

    static std::vector<std::string> splitPath(std::string_view path);
    static bool matchSegments(const std::vector<std::string>& pattern_segments,
                              const std::vector<std::string>& path_segments,
                              std::unordered_map<std::string, std::string>& params_out);

    std::vector<RouteEntry> routes_;
};

}  // namespace secnote::server
