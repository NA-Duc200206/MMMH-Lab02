#pragma once

#include "server/auth/auth_service.h"
#include "server/http/router.h"

namespace secnote::server {

void registerAuthRoutes(HttpRouter& router, AuthService& auth_service);

}  // namespace secnote::server
