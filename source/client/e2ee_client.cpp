#include "client/e2ee_client.h"

namespace secnote::client {

E2eeClient::E2eeClient(const ApiClient& api) : api_(api) {}

bool E2eeClient::shareNoteE2ee(const std::string& /*token*/,
                               const std::string& /*note_id*/,
                               const std::string& /*recipient_username*/) {
    // TODO: Part 3 - fetch peer public key, derive session key, wrap note_key, clear session key.
    (void)api_;
    return false;
}

}  // namespace secnote::client
