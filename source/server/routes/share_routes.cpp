#include "server/routes/share_routes.h"

namespace secnote::server {

void registerShareRoutes(HttpRouter& router,
                         ShareService& share_service,
                         const IAuthVerifier& auth_verifier) {
    (void)share_service;
    (void)auth_verifier;

    router.post("/api/v1/shares", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 4 - create share link");
    });

    router.get("/api/v1/shares", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 4 - list share links");
    });

    router.get("/api/v1/shares/:share_id/meta", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 4 - get share metadata");
    });

    router.get("/api/v1/shares/:share_id", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 4 - access share link");
    });

    router.del("/api/v1/shares/:share_id", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 4 - revoke share link");
    });
}

}  // namespace secnote::server
