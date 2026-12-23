#pragma once

#include "server/db/database.h"
#include "server/notes/note_types.h"

#include <string>
#include <vector>

namespace secnote::server {

class NoteService final : public INoteOwnershipChecker {
public:
    explicit NoteService(Database& db);

    // Kiểm tra ghi chú có tồn tại trong DB hay không (dùng chung cho Phần 4).
    bool noteExists(const std::string& note_id) const override;
    // Kiểm tra user_id có sở hữu note_id hay không (chống tạo link cho note người khác).
    bool isOwner(const std::string& user_id, const std::string& note_id) const override;
    // Xóa ghi chú trong DB và file blob mã hóa trên đĩa (dùng cho delete & auto_delete_note).
    bool deleteNoteById(const std::string& note_id) override;

    // TODO: Part 2 - Liệt kê các ghi chú của owner_id (bổ sung thêm uploadNote, getNote).
    std::vector<NoteSummary> listNotes(const std::string& owner_id) const;

private:
    Database& db_;
};

}  // namespace secnote::server
