#include "client/note_client.h"

namespace secnote::client {

NoteClient::NoteClient(const ApiClient& api) : api_(api) {}

bool NoteClient::uploadNote(const std::string& /*token*/, const std::string& /*file_path*/) {
    // TODO: Part 2 - encrypt file with random note_key (AES-256-GCM) and upload.
    (void)api_;
    return false;
}

}  // namespace secnote::client
