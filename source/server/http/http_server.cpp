#include "server/http/http_server.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <cstring>
#include <memory>
#include <string>
#include <unordered_map>

namespace secnote::server {
namespace {

struct ConnectionContext {
    std::string body;
};

MHD_Result collectHeader(void* cls, enum MHD_ValueKind /*kind*/, const char* key, const char* value) {
    auto* map = static_cast<std::unordered_map<std::string, std::string>*>(cls);
    if (key != nullptr && value != nullptr) {
        (*map)[key] = value;
    }
    return MHD_YES;
}

void cleanupConnection(void* /*cls*/,
                       struct MHD_Connection* /*connection*/,
                       void** con_cls,
                       enum MHD_RequestTerminationCode /*toe*/) {
    if (con_cls != nullptr && *con_cls != nullptr) {
        delete static_cast<ConnectionContext*>(*con_cls);
        *con_cls = nullptr;
    }
}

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
        resp.body.size(),
        const_cast<char*>(resp.body.data()),
        MHD_RESPMEM_MUST_COPY);
    if (mhd_resp == nullptr) {
        return MHD_NO;
    }

    for (const auto& [k, v] : resp.headers) {
        MHD_add_response_header(mhd_resp, k.c_str(), v.c_str());
    }

    const MHD_Result ret =
        MHD_queue_response(connection, static_cast<unsigned int>(resp.status), mhd_resp);
    MHD_destroy_response(mhd_resp);
    return ret;
}

}  // namespace

HttpServer::HttpServer(std::string host, std::uint16_t port, const HttpRouter& router)
    : host_(std::move(host)), port_(port), router_(router) {}

HttpServer::~HttpServer() {
    stop();
}

bool HttpServer::start() {
    if (daemon_ != nullptr) {
        return true;
    }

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
        port_,
        nullptr,
        nullptr,
        &handleRequest,
        const_cast<HttpRouter*>(&router_),
        MHD_OPTION_SOCK_ADDR,
        &addr,
        MHD_OPTION_NOTIFY_COMPLETED,
        &cleanupConnection,
        nullptr,
        MHD_OPTION_END);

    return daemon_ != nullptr;
}

void HttpServer::stop() {
    if (daemon_ != nullptr) {
        MHD_stop_daemon(daemon_);
        daemon_ = nullptr;
    }
}

}  // namespace secnote::server
