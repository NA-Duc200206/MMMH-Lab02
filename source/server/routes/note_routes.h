#pragma once

#include "server/auth/auth_types.h"
#include "server/http/router.h"
#include "server/notes/note_service.h"

namespace secnote::server {

// Gắn 4 endpoint quản lý ghi chú (POST/GET /api/v1/notes, GET/DELETE /api/v1/notes/:note_id).
void registerNoteRoutes(HttpRouter& router,
                        NoteService& note_service,
                        const IAuthVerifier& auth_verifier);

}  // namespace secnote::server
