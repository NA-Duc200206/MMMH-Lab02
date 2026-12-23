#pragma once

#include "server/http/http_types.h"

#include <optional>
#include <string>

namespace lab02::server {

struct AuthContext {
    std::string user_id;
    std::string username;
};

class IAuthVerifier {
public:
    virtual ~IAuthVerifier() = default;
    virtual std::optional<AuthContext> verify(const HttpRequest& request) const = 0;
};

}  // namespace lab02::server
