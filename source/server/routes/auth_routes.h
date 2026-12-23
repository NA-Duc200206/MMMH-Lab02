#pragma once

#include "server/auth/auth_service.h"
#include "server/http/router.h"

namespace secnote::server {

// Gắn 2 endpoint xác thực (POST /api/v1/auth/register, /api/v1/auth/login) vào router.
void registerAuthRoutes(HttpRouter& router, AuthService& auth_service);

}  // namespace secnote::server
