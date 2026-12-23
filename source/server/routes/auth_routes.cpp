#include "server/routes/auth_routes.h"

namespace secnote::server {

void registerAuthRoutes(HttpRouter& router, AuthService& auth_service) {
    (void)auth_service;

    router.post("/api/v1/auth/register", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 1 - auth register");
    });

    router.post("/api/v1/auth/login", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 1 - auth login");
    });

    router.post("/api/v1/auth/logout", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 1 - auth logout");
    });
}

}  // namespace secnote::server
