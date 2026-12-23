#pragma once

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace secnote::server {

struct HttpRequest {
    std::string method;
    std::string path;
    std::string raw_query;
    std::string body;
    std::unordered_map<std::string, std::string> path_params;
    std::unordered_map<std::string, std::string> query_params;
    std::unordered_map<std::string, std::string> headers;

    std::optional<std::string> getHeaderCaseInsensitive(std::string_view name) const {
        auto toLower = [](std::string_view s) {
            std::string out;
            out.reserve(s.size());
            for (unsigned char c : s) {
                out.push_back(static_cast<char>(std::tolower(c)));
            }
            return out;
        };
        const std::string target = toLower(name);
        for (const auto& [k, v] : headers) {
            if (toLower(k) == target) {
                return v;
            }
        }
        return std::nullopt;
    }

    std::optional<std::string> getBearerToken() const {
        const auto auth = getHeaderCaseInsensitive("Authorization");
        if (!auth.has_value()) {
            return std::nullopt;
        }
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
                    nlohmann::json{
                        {"error",
                         {
                             {"code", code},
                             {"message", message},
                         }},
                    });
    }
};

}  // namespace secnote::server
