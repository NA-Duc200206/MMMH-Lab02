#pragma once

#include "server/auth/auth_types.h"
#include "server/e2ee/e2ee_service.h"
#include "server/http/router.h"

namespace secnote::server {

void registerE2eeRoutes(HttpRouter& router,
                        E2eeService& e2ee_service,
                        const IAuthVerifier& auth_verifier);

}  // namespace secnote::server
