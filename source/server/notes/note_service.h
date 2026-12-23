#pragma once

#include "server/db/database.h"
#include "server/notes/note_types.h"

#include <string>
#include <vector>

namespace secnote::server {

class NoteService final : public INoteOwnershipChecker {
public:
    explicit NoteService(Database& db);

    bool noteExists(const std::string& note_id) const override;
    bool isOwner(const std::string& user_id, const std::string& note_id) const override;
    bool deleteNoteById(const std::string& note_id) override;

    // TODO: Part 2 - implement uploadNote, listNotes, getNote.
    std::vector<NoteSummary> listNotes(const std::string& owner_id) const;

private:
    Database& db_;
};

}  // namespace secnote::server
