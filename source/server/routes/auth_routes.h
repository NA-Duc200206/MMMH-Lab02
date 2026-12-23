#pragma once

#include "server/auth/auth_service.h"
#include "server/http/router.h"

namespace lab02::server {

void registerAuthRoutes(HttpRouter& router, AuthService& auth_service);

}  // namespace lab02::server
