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

namespace secnote::http {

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

struct HttpResponse {
    int status = 200;
    std::unordered_map<std::string, std::string> headers;
    std::string body;

    static HttpResponse json(int status_code, const nlohmann::json& payload) {
        HttpResponse resp;
        resp.status = status_code;
        resp.headers["Content-Type"] = "application/json; charset=utf-8";
        resp.body = payload.dump();
        return resp;
    }

    static HttpResponse error(int status_code,
                              std::string_view code,
                              std::string_view message) {
        return json(status_code,
                    nlohmann::json{{"error", {{"code", code}, {"message", message}}}});
    }
};

using HttpHandler = std::function<HttpResponse(const HttpRequest&)>;

class HttpRouter {
public:
    void addRoute(std::string method, std::string pattern, HttpHandler handler);
    void get(std::string pattern, HttpHandler handler);
    void post(std::string pattern, HttpHandler handler);
    void put(std::string pattern, HttpHandler handler);
    void del(std::string pattern, HttpHandler handler);

    HttpResponse dispatch(HttpRequest request) const;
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

class HttpServer {
public:
    HttpServer(std::string host, std::uint16_t port, const HttpRouter& router);
    ~HttpServer();

    HttpServer(const HttpServer&) = delete;
    HttpServer& operator=(const HttpServer&) = delete;

    bool start();
    void stop();
    bool isRunning() const { return daemon_ != nullptr; }

private:
    std::string host_;
    std::uint16_t port_ = 0;
    const HttpRouter& router_;
    MHD_Daemon* daemon_ = nullptr;
};

}  // namespace secnote::http
