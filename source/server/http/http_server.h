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

    // Khởi chạy máy chủ libmicrohttpd trên host:port; trả false nếu bind cổng thất bại.
    bool start();
    // Dừng máy chủ và giải phóng tài nguyên (tự động gọi trong destructor).
    void stop();
    // Trả true nếu daemon HTTP đang hoạt động.
    bool isRunning() const { return daemon_ != nullptr; }

    // Trả cổng / địa chỉ host đang cấu hình.
    std::uint16_t port() const { return port_; }
    const std::string& host() const { return host_; }

private:
    std::string host_;
    std::uint16_t port_ = 0;
    const HttpRouter& router_;
    MHD_Daemon* daemon_ = nullptr;
};

}  // namespace secnote::server
