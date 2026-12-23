#pragma once

#include <sqlite3.h>

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

// Không gian tên chứa logic phía server (cơ sở dữ liệu nghiệp vụ, lưu trữ ghi chú, routes và chia sẻ tạm thời).
namespace secnote::server {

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

private:
    sqlite3* db_ = nullptr;
    mutable std::mutex mutex_;
};

}  // namespace secnote::server
