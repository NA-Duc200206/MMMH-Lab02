#pragma once

#include <cstdint>
#include <string>

namespace secnote::server {

struct NoteSummary {
    std::string note_id;
    std::string owner_id;
    std::int64_t size_bytes = 0;
    std::int64_t created_at = 0;
};

// Hợp đồng để Phần 4 kiểm tra quyền sở hữu ghi chú và xóa ghi chú gốc khi bật auto_delete_note.
class INoteOwnershipChecker {
public:
    virtual ~INoteOwnershipChecker() = default;
    // Kiểm tra note_id có tồn tại trong bảng `notes` không.
    virtual bool noteExists(const std::string& note_id) const = 0;
    // Kiểm tra user_id có phải chủ sở hữu của note_id không.
    virtual bool isOwner(const std::string& user_id, const std::string& note_id) const = 0;
    // Xóa bản ghi trong `notes` và file ciphertext tương ứng trên ổ đĩa.
    virtual bool deleteNoteById(const std::string& note_id) = 0;
};

}  // namespace secnote::server
