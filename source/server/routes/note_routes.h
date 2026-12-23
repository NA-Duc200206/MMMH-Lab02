#pragma once

#include "server/auth/auth_types.h"
#include "server/http/router.h"
#include "server/notes/note_service.h"

namespace secnote::server {

void registerNoteRoutes(HttpRouter& router,
                        NoteService& note_service,
                        const IAuthVerifier& auth_verifier);

}  // namespace secnote::server
