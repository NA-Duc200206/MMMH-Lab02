#pragma once

#include "auth_service.h"
#include "server/http_server.h"
#include "server/note_store.h"
#include "server/server_db.h"
#include "server/share_service.h"

#include <mutex>
#include <optional>

// Không gian tên chứa các hàm đăng ký route REST API và middleware xác thực JWT phía server.
namespace secnote::server {

// Xác thực header "Authorization: Bearer <jwt>" bằng AuthService (thread-safe); trả std::nullopt nếu thiếu hoặc sai token.
std::optional<Session> verifyBearer(const http::HttpRequest& req,
                                    AuthService& auth,
                                    std::mutex& auth_mu);

// Đăng ký toàn bộ endpoint API vào `router`: /health, /auth/*, /notes*, /shares* và stub 501 cho /e2ee*.
void registerRoutes(http::HttpRouter& router,
                    AuthService& auth,
                    std::mutex& auth_mu,
                    ServerDb& db,
                    NoteStore& note_store,
                    ShareService& share_service);

}  // namespace secnote::server
