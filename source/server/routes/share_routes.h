#pragma once

#include "server/access_control/share_service.h"
#include "server/auth/auth_types.h"
#include "server/http/router.h"

namespace secnote::server {

// Gắn 5 endpoint URL tạm thời (POST/GET /api/v1/shares, GET meta, GET/DELETE :share_id).
void registerShareRoutes(HttpRouter& router,
                         ShareService& share_service,
                         const IAuthVerifier& auth_verifier);

}  // namespace secnote::server
