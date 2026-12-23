#include "server/http/router.h"

#include <algorithm>
#include <utility>

namespace secnote::server {

std::vector<std::string> HttpRouter::splitPath(std::string_view path) {
    std::vector<std::string> segments;
    std::size_t pos = 0;
    while (pos < path.size()) {
        while (pos < path.size() && path[pos] == '/') {
            ++pos;
        }
        if (pos >= path.size()) {
            break;
        }
        const std::size_t next = path.find('/', pos);
        if (next == std::string_view::npos) {
            segments.emplace_back(path.substr(pos));
            break;
        }
        segments.emplace_back(path.substr(pos, next - pos));
        pos = next + 1;
    }
    return segments;
}

bool HttpRouter::matchSegments(const std::vector<std::string>& pattern_segments,
                               const std::vector<std::string>& path_segments,
                               std::unordered_map<std::string, std::string>& params_out) {
    if (pattern_segments.size() != path_segments.size()) {
        return false;
    }
    std::unordered_map<std::string, std::string> captured;
    for (std::size_t i = 0; i < pattern_segments.size(); ++i) {
        const auto& pat = pattern_segments[i];
        const auto& seg = path_segments[i];
        if (!pat.empty() && pat.front() == ':') {
            if (seg.empty()) {
                return false;
            }
            captured[pat.substr(1)] = seg;
        } else if (pat != seg) {
            return false;
        }
    }
    params_out = std::move(captured);
    return true;
}

std::unordered_map<std::string, std::string> HttpRouter::parseQueryString(std::string_view query) {
    std::unordered_map<std::string, std::string> params;
    if (!query.empty() && query.front() == '?') {
        query.remove_prefix(1);
    }
    std::size_t pos = 0;
    while (pos < query.size()) {
        const std::size_t amp = query.find('&', pos);
        const std::string_view pair =
            (amp == std::string_view::npos) ? query.substr(pos) : query.substr(pos, amp - pos);
        if (!pair.empty()) {
            const std::size_t eq = pair.find('=');
            if (eq == std::string_view::npos) {
                params[std::string(pair)] = "";
            } else {
                params[std::string(pair.substr(0, eq))] = std::string(pair.substr(eq + 1));
            }
        }
        if (amp == std::string_view::npos) {
            break;
        }
        pos = amp + 1;
    }
    return params;
}

void HttpRouter::addRoute(std::string method, std::string pattern, HttpHandler handler) {
    RouteEntry entry;
    entry.method = std::move(method);
    entry.pattern = std::move(pattern);
    entry.segments = splitPath(entry.pattern);
    entry.has_params = std::any_of(entry.segments.begin(), entry.segments.end(),
                                   [](const std::string& s) { return !s.empty() && s.front() == ':'; });
    entry.handler = std::move(handler);
    routes_.push_back(std::move(entry));
}

void HttpRouter::get(std::string pattern, HttpHandler handler) {
    addRoute("GET", std::move(pattern), std::move(handler));
}

void HttpRouter::post(std::string pattern, HttpHandler handler) {
    addRoute("POST", std::move(pattern), std::move(handler));
}

void HttpRouter::put(std::string pattern, HttpHandler handler) {
    addRoute("PUT", std::move(pattern), std::move(handler));
}

void HttpRouter::del(std::string pattern, HttpHandler handler) {
    addRoute("DELETE", std::move(pattern), std::move(handler));
}

HttpResponse HttpRouter::dispatch(HttpRequest request) const {
    if (request.query_params.empty() && !request.raw_query.empty()) {
        request.query_params = parseQueryString(request.raw_query);
    }

    const auto path_segments = splitPath(request.path);

    // Prefer exact static matches before parameterized routes.
    for (const auto& route : routes_) {
        if (route.has_params || route.method != request.method) {
            continue;
        }
        std::unordered_map<std::string, std::string> params;
        if (matchSegments(route.segments, path_segments, params)) {
            request.path_params = std::move(params);
            return route.handler(request);
        }
    }

    for (const auto& route : routes_) {
        if (!route.has_params || route.method != request.method) {
            continue;
        }
        std::unordered_map<std::string, std::string> params;
        if (matchSegments(route.segments, path_segments, params)) {
            request.path_params = std::move(params);
            return route.handler(request);
        }
    }

    return HttpResponse::error(404, "NOT_FOUND", "Endpoint not found");
}

}  // namespace secnote::server
