#pragma once

#include <sqlite3.h>

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

// Không gian tên chứa logic phía server (cơ sở dữ liệu nghiệp vụ, lưu trữ ghi chú, routes và chia sẻ tạm thời).
namespace secnote::server {

// Bản ghi chia sẻ ghi chú đầu-cuối (E2EE) giữa hai người dùng qua X25519 + AES-256-GCM.
struct E2eeShareRecord {
    std::string e2ee_share_id;
    std::string note_id;
    std::string sender_username;
    std::string recipient_username;
    std::vector<std::uint8_t> ephemeral_pub;
    std::vector<std::uint8_t> wrapped_key;
    std::vector<std::uint8_t> wrap_iv;
    std::vector<std::uint8_t> wrap_tag;
    std::string status;
    std::int64_t created_at = 0;
};

// Quản lý kết nối SQLite cho các bảng nghiệp vụ (user_kdf_salts, notes, e2ee_public_keys, e2ee_shares, share_links).
// Dùng chung file DB (ví dụ data/notes.db) nhưng KHÔNG đụng bảng `users` / `revoked_tokens` của UserStore.
class ServerDb {
public:
    // Mở (hoặc tạo mới) file SQLite tại `path`, bật foreign_keys, busy_timeout và WAL (nếu không phải :memory:).
    explicit ServerDb(const std::string& path);
    // Đóng kết nối SQLite đang mở.
    ~ServerDb();

    ServerDb(const ServerDb&) = delete;
    ServerDb& operator=(const ServerDb&) = delete;

    // Trả con trỏ kết nối sqlite3 thô để lớp store/service thực thi câu lệnh chuẩn bị sẵn.
    sqlite3* handle() const { return db_; }
    // Trả mutex đồng bộ truy cập DB giữa các luồng (lưu ý: không phải mutex đệ quy).
    std::mutex& mutex() const { return mutex_; }

    // Khởi tạo toàn bộ bảng nghiệp vụ và index nếu chưa tồn tại.
    void initializeSchema();
    // Thực thi trực tiếp một hoặc nhiều câu lệnh SQL không tham số; ném exception nếu lỗi.
    void exec(const std::string& sql);

    // Lấy salt Argon2id 16-byte cố định cho user (tự tạo bằng INSERT OR IGNORE nếu chưa có) để client dẫn xuất Master Key.
    std::vector<std::uint8_t> getOrCreateKdfSalt(const std::string& username);

    // Lưu hoặc cập nhật khóa công khai X25519 32-byte của `username` trong bảng `e2ee_public_keys`.
    void upsertE2eePublicKey(const std::string& username,
                             const std::vector<std::uint8_t>& public_key,
                             std::int64_t now_unix);
    // Lấy khóa công khai X25519 của `username`; trả std::nullopt nếu chưa đăng ký.
    std::optional<std::vector<std::uint8_t>> getE2eePublicKey(const std::string& username) const;

    // Tạo bản ghi chia sẻ E2EE mới trong `e2ee_shares` và trả `e2ee_share_id`.
    std::string createE2eeShare(const std::string& note_id,
                                const std::string& sender_username,
                                const std::string& recipient_username,
                                const std::vector<std::uint8_t>& ephemeral_pub,
                                const std::vector<std::uint8_t>& wrapped_key,
                                const std::vector<std::uint8_t>& wrap_iv,
                                const std::vector<std::uint8_t>& wrap_tag,
                                std::int64_t now_unix);

    // Liệt kê các bản ghi E2EE đang ACTIVE cho `username` (mặc định là người nhận; `as_sender = true` để xem đã gửi).
    std::vector<E2eeShareRecord> listE2eeSharesForUser(const std::string& username,
                                                       bool as_sender = false) const;

    // Lấy chi tiết một bản ghi E2EE theo `e2ee_share_id`.
    std::optional<E2eeShareRecord> getE2eeShareById(const std::string& e2ee_share_id) const;

    // Thu hồi (đặt status = 'REVOKED') một bản ghi E2EE thuộc `sender_username`.
    bool revokeE2eeShare(const std::string& sender_username, const std::string& e2ee_share_id);

private:
    sqlite3* db_ = nullptr;
    mutable std::mutex mutex_;
};

}  // namespace secnote::server
