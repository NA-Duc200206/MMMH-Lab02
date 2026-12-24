// ============================================================================
// File: http_server.cpp — Tầng máy chủ HTTP nhúng (libmicrohttpd + HttpRouter)
// Vai trò: Phân tách đường dẫn/tham số động (`:param`), định tuyến request HTTP
//          tới handler tương ứng và quản lý vòng đời daemon `libmicrohttpd`.
// ============================================================================
#include "server/http_server.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <string>
#include <unordered_map>
#include <utility>

namespace secnote::http {
namespace {

// Bộ đệm tích lũy dần dữ liệu request body trong vòng đời một kết nối HTTP của libmicrohttpd.
struct ConnectionContext {
    std::string body;
};

// Callback của libmicrohttpd thu thập từng cặp header/query vào unordered_map.
MHD_Result collectHeader(void* cls, enum MHD_ValueKind /*kind*/, const char* key, const char* value) {
    auto* map = static_cast<std::unordered_map<std::string, std::string>*>(cls);
    if (key != nullptr && value != nullptr) (*map)[key] = value;
    return MHD_YES;
}

// Callback giải phóng bộ đệm ConnectionContext khi một request HTTP kết thúc.
void cleanupConnection(void* /*cls*/,
                       struct MHD_Connection* /*connection*/,
                       void** con_cls,
                       enum MHD_RequestTerminationCode /*toe*/) {
    if (con_cls != nullptr && *con_cls != nullptr) {
        delete static_cast<ConnectionContext*>(*con_cls);
        *con_cls = nullptr;
    }
}

// ----------------------------------------------------------------------------
// handleRequest (callback 3 pha của libmicrohttpd)
// - Pha 1 (`*con_cls == nullptr`): cấp phát `ConnectionContext` mới cho request.
// - Pha 2 (`*upload_data_size != 0`): tích lũy từng mảnh body vào `ctx->body`.
// - Pha 3 (`*upload_data_size == 0`): đóng gói `HttpRequest`, gọi `HttpRouter::dispatch`,
//                                     sao chép response body (`MHD_RESPMEM_MUST_COPY`) và gửi đi.
// ----------------------------------------------------------------------------
MHD_Result handleRequest(void* cls,
                         struct MHD_Connection* connection,
                         const char* url,
                         const char* method,
                         const char* /*version*/,
                         const char* upload_data,
                         size_t* upload_data_size,
                         void** con_cls) {
    if (*con_cls == nullptr) {
        *con_cls = new ConnectionContext();
        return MHD_YES;
    }

    auto* ctx = static_cast<ConnectionContext*>(*con_cls);
    if (*upload_data_size != 0) {
        ctx->body.append(upload_data, *upload_data_size);
        *upload_data_size = 0;
        return MHD_YES;
    }

    const auto* router = static_cast<const HttpRouter*>(cls);
    HttpRequest req;
    req.method = method ? method : "";
    req.path = url ? url : "";
    req.body = ctx->body;

    MHD_get_connection_values(connection, MHD_HEADER_KIND, &collectHeader, &req.headers);
    MHD_get_connection_values(connection, MHD_GET_ARGUMENT_KIND, &collectHeader, &req.query_params);

    const HttpResponse resp = router->dispatch(std::move(req));

    MHD_Response* mhd_resp = MHD_create_response_from_buffer(
        resp.body.size(), const_cast<char*>(resp.body.data()), MHD_RESPMEM_MUST_COPY);
    if (mhd_resp == nullptr) return MHD_NO;

    for (const auto& kv : resp.headers) {
        MHD_add_response_header(mhd_resp, kv.first.c_str(), kv.second.c_str());
    }

    const MHD_Result ret =
        MHD_queue_response(connection, static_cast<unsigned int>(resp.status), mhd_resp);
    MHD_destroy_response(mhd_resp);
    return ret;
}

}  // namespace

std::vector<std::string> HttpRouter::splitPath(std::string_view path) {
    std::vector<std::string> segments;
    std::size_t pos = 0;
    while (pos < path.size()) {
        while (pos < path.size() && path[pos] == '/') ++pos;
        if (pos >= path.size()) break;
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

// Khớp từng đoạn URL; đoạn bắt đầu bằng `:` (vd `:note_id`) sẽ bắt giá trị vào `params_out`.
bool HttpRouter::matchSegments(const std::vector<std::string>& pattern_segments,
                               const std::vector<std::string>& path_segments,
                               std::unordered_map<std::string, std::string>& params_out) {
    if (pattern_segments.size() != path_segments.size()) return false;
    std::unordered_map<std::string, std::string> captured;
    for (std::size_t i = 0; i < pattern_segments.size(); ++i) {
        const auto& pat = pattern_segments[i];
        const auto& seg = path_segments[i];
        if (!pat.empty() && pat.front() == ':') {
            if (seg.empty()) return false;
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
    if (!query.empty() && query.front() == '?') query.remove_prefix(1);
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
        if (amp == std::string_view::npos) break;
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

// ----------------------------------------------------------------------------
// HttpRouter::dispatch
// - Cơ chế: Duyệt 2 lượt — ưu tiên khớp các route tĩnh (`has_params == false`)
//           trước route động (`:param`) để tham số không vô tình nuốt đường dẫn cố định.
// - Đầu ra: `HttpResponse` từ handler tương ứng hoặc HTTP 404 JSON nếu không khớp.
// ----------------------------------------------------------------------------
HttpResponse HttpRouter::dispatch(HttpRequest request) const {
    if (request.query_params.empty() && !request.raw_query.empty()) {
        request.query_params = parseQueryString(request.raw_query);
    }

    const auto path_segments = splitPath(request.path);
    for (bool match_params : {false, true}) {
        for (const auto& route : routes_) {
            if (route.has_params != match_params || route.method != request.method) continue;
            std::unordered_map<std::string, std::string> params;
            if (matchSegments(route.segments, path_segments, params)) {
                request.path_params = std::move(params);
                return route.handler(request);
            }
        }
    }
    return HttpResponse::error(404, "NOT_FOUND", "Endpoint not found");
}

HttpServer::HttpServer(std::string host, std::uint16_t port, const HttpRouter& router)
    : host_(std::move(host)), port_(port), router_(router) {}

HttpServer::~HttpServer() { stop(); }

// Khởi chạy daemon libmicrohttpd chế độ thread-per-connection; gắn `cleanupConnection` giải phóng bộ đệm.
bool HttpServer::start() {
    if (daemon_ != nullptr) return true;

    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port_);
    if (host_.empty() || host_ == "0.0.0.0") {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, host_.c_str(), &addr.sin_addr) != 1) {
        return false;
    }

    daemon_ = MHD_start_daemon(
        MHD_USE_INTERNAL_POLLING_THREAD | MHD_USE_THREAD_PER_CONNECTION,
        port_, nullptr, nullptr, &handleRequest, const_cast<HttpRouter*>(&router_),
        MHD_OPTION_SOCK_ADDR, &addr,
        MHD_OPTION_NOTIFY_COMPLETED, &cleanupConnection, nullptr,
        MHD_OPTION_END);

    return daemon_ != nullptr;
}

void HttpServer::stop() {
    if (daemon_ != nullptr) {
        MHD_stop_daemon(daemon_);
        daemon_ = nullptr;
    }
}

}  // namespace secnote::http
