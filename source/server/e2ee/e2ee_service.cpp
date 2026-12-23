#include "server/e2ee/e2ee_service.h"

namespace secnote::server {

E2eeService::E2eeService(Database& db) : db_(db) {
    (void)db_;
}

}  // namespace secnote::server
