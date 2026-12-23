#include "server/routes/e2ee_routes.h"

namespace secnote::server {

void registerE2eeRoutes(HttpRouter& router,
                        E2eeService& e2ee_service,
                        const IAuthVerifier& auth_verifier) {
    (void)e2ee_service;
    (void)auth_verifier;

    router.put("/api/v1/e2ee/public-key", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 3 - put public key");
    });

    router.get("/api/v1/e2ee/public-key/:username", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 3 - get public key");
    });

    router.post("/api/v1/e2ee/shares", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 3 - create e2ee share");
    });

    router.get("/api/v1/e2ee/shares", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 3 - list e2ee shares");
    });

    router.del("/api/v1/e2ee/shares/:e2ee_share_id", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 3 - revoke e2ee share");
    });
}

}  // namespace secnote::server
