#pragma once

#include "auth_service.h"
#include "server/http_server.h"
#include "server/server_db.h"
#include "server/share_service.h"

#include <mutex>
#include <optional>

namespace secnote::server {

// Xác thực header "Authorization: Bearer <jwt>" bằng AuthService (thread-safe).
std::optional<Session> verifyBearer(const http::HttpRequest& req,
                                    AuthService& auth,
                                    std::mutex& auth_mu);

// Gắn toàn bộ routes: /health, /auth/* (nối thật AuthService), và stub 501 cho /notes*, /e2ee*, /shares*.
void registerRoutes(http::HttpRouter& router,
                    AuthService& auth,
                    std::mutex& auth_mu,
                    ServerDb& db,
                    ShareService& share_service);

}  // namespace secnote::server
