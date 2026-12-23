#include "server/routes/note_routes.h"

namespace secnote::server {

void registerNoteRoutes(HttpRouter& router,
                        NoteService& note_service,
                        const IAuthVerifier& auth_verifier) {
    (void)note_service;
    (void)auth_verifier;

    router.post("/api/v1/notes", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 2 - upload note");
    });

    router.get("/api/v1/notes", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 2 - list notes");
    });

    router.get("/api/v1/notes/:note_id", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 2 - get note");
    });

    router.del("/api/v1/notes/:note_id", [](const HttpRequest&) {
        return HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 2 - delete note");
    });
}

}  // namespace secnote::server
