#include "server/notes/note_service.h"

namespace secnote::server {

NoteService::NoteService(Database& db) : db_(db) {}

bool NoteService::noteExists(const std::string& /*note_id*/) const {
    // TODO: Part 2 - query `notes` table to check if note_id exists.
    (void)db_;
    return false;
}

bool NoteService::isOwner(const std::string& /*user_id*/, const std::string& /*note_id*/) const {
    // TODO: Part 2 - verify user_id owns note_id in `notes` table.
    return false;
}

bool NoteService::deleteNoteById(const std::string& /*note_id*/) {
    // TODO: Part 2 - delete note row and remove encrypted blob file on disk.
    return false;
}

std::vector<NoteSummary> NoteService::listNotes(const std::string& /*owner_id*/) const {
    // TODO: Part 2 - list encrypted notes owned by owner_id.
    return {};
}

}  // namespace secnote::server
