#pragma once

#include "auth_service.h"
#include "server/http_server.h"
#include "server/note_store.h"
#include "server/server_db.h"
#include "server/share_service.h"

#include <mutex>
#include <optional>

namespace secnote::server {

// Xác thực header "Authorization: Bearer <jwt>" bằng AuthService (thread-safe).
std::optional<Session> verifyBearer(const http::HttpRequest& req,
                                    AuthService& auth,
                                    std::mutex& auth_mu);

// Gắn toàn bộ routes: /health, /auth/*, /notes*, và stub 501 cho /e2ee*, /shares*.
void registerRoutes(http::HttpRouter& router,
                    AuthService& auth,
                    std::mutex& auth_mu,
                    ServerDb& db,
                    NoteStore& note_store,
                    ShareService& share_service);

}  // namespace secnote::server
