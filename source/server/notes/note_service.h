#pragma once

#include "server/db/database.h"

#include <cstdint>
#include <string>
#include <vector>

namespace secnote::server {

// Thông tin tóm tắt của một ghi chú trả về khi liệt kê.
struct NoteSummary {
    std::string note_id;
    std::string owner_id;
    std::int64_t size_bytes = 0;
    std::int64_t created_at = 0;
};

// TODO: Part 2 - Cài đặt CRUD bảng `notes` và lưu/đọc/xóa file ciphertext trong storage/.
class NoteService {
public:
    explicit NoteService(Database& db);

    // Kiểm tra note_id có tồn tại trong bảng `notes` không (Phần 4 gọi khi tạo link).
    bool noteExists(const std::string& note_id) const;
    // Kiểm tra user_id có phải chủ sở hữu của note_id không (chống tạo link trộm).
    bool isOwner(const std::string& user_id, const std::string& note_id) const;
    // Xóa bản ghi trong `notes` và file blob ciphertext tương ứng trên ổ đĩa.
    bool deleteNoteById(const std::string& note_id);
    // Liệt kê các ghi chú thuộc sở hữu của owner_id (bổ sung thêm uploadNote, getNote).
    std::vector<NoteSummary> listNotes(const std::string& owner_id) const;

private:
    Database& db_;
};

}  // namespace secnote::server
