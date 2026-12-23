#pragma once

#include "server/access_control/share_service.h"
#include "server/auth/auth_types.h"
#include "server/http/router.h"

namespace secnote::server {

void registerShareRoutes(HttpRouter& router,
                         ShareService& share_service,
                         const IAuthVerifier& auth_verifier);

}  // namespace secnote::server
