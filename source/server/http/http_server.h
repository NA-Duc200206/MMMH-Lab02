#pragma once

#include "server/http/router.h"

#include <microhttpd.h>

#include <cstdint>
#include <string>

namespace secnote::server {

class HttpServer {
public:
    HttpServer(std::string host, std::uint16_t port, const HttpRouter& router);
    ~HttpServer();

    HttpServer(const HttpServer&) = delete;
    HttpServer& operator=(const HttpServer&) = delete;

    bool start();
    void stop();
    bool isRunning() const { return daemon_ != nullptr; }

    std::uint16_t port() const { return port_; }
    const std::string& host() const { return host_; }

private:
    std::string host_;
    std::uint16_t port_ = 0;
    const HttpRouter& router_;
    MHD_Daemon* daemon_ = nullptr;
};

}  // namespace secnote::server
