#pragma once

#include "client/api_client.h"
#include "note_service.h"

#include <cstdint>
#include <string>
#include <vector>

// Không gian tên chứa cài đặt NoteService phía client giao tiếp với SecNote server qua HTTP.
namespace secnote::client {

// Cài đặt NoteService giao tiếp với secnote_server qua HTTP.
// Dùng thẳng với runCli(service) trong cli.cpp mà không cần sửa giao diện dòng lệnh của nhóm.
class RemoteNoteService final : public NoteService {
public:
    // Khởi tạo client kết nối tới `server_url`; đặt `low_cost_kdf = true` chỉ dùng trong test để Argon2id chạy nhanh.
    explicit RemoteNoteService(std::string server_url = "http://127.0.0.1:8080",
                               bool low_cost_kdf = false);
    // Xóa sạch `master_key_` khỏi bộ nhớ khi đối tượng bị hủy.
    ~RemoteNoteService() override;

    // Gọi POST /api/v1/auth/register để đăng ký tài khoản mới trên server.
    Result registerUser(const std::string& user, const std::string& pass) override;
    // Gọi POST /api/v1/auth/login, lưu JWT và dẫn xuất Master Key 32-byte từ `kdf_salt_b64`.
    Result login(const std::string& user, const std::string& pass) override;
    // Thu hồi JWT trên server (POST /api/v1/auth/logout), xóa sạch `master_key_`, `token_` và `user_`.
    void logout() override;
    // Trả tên người dùng đang đăng nhập (hoặc chuỗi rỗng nếu chưa đăng nhập).
    std::string currentUser() const override;

    // Đọc file `path`, mã hóa nội dung và tên file bằng AES-256-GCM với khóa ngẫu nhiên riêng, bọc khóa bằng Master Key và tải lên server.
    Result upload(const std::string& path) override;
    // Lấy danh sách ghi chú của user hiện tại, mở khóa và giải mã tên từng ghi chú phía client.
    std::vector<Note> listNotes() const override;
    // Tải ghi chú `id` từ server, mở khóa `note_key`, giải mã/xác thực GCM và ghi kết quả ra `outPath`.
    Result download(const std::string& id, const std::string& outPath) override;
    // Gửi DELETE /api/v1/notes/<id> để xóa ghi chú của user trên server.
    Result remove(const std::string& id) override;

    // Tạo URL chia sẻ Zero-Knowledge với thời hạn `minutes` phút và giới hạn `maxViews` lượt (không yêu cầu đăng nhập).
    Result share(const std::string& id, int minutes, int maxViews) override;
    // Tạo URL chia sẻ Zero-Knowledge theo đơn vị giây (`ttl_seconds`), `max_views` và tùy chọn bắt buộc đăng nhập (`require_auth`).
    Result shareWithTtlSeconds(const std::string& id,
                               std::int64_t ttl_seconds,
                               int max_views,
                               bool require_auth = false);
    // Tách khóa `#k=` cục bộ, tải ciphertext từ URL đã cắt fragment, giải mã AES-256-GCM và ghi ra `outPath`.
    Result openUrl(const std::string& url, const std::string& outPath) override;
    // Gửi DELETE /api/v1/shares/<id> để thu hồi liên kết chia sẻ (theo `share_id` hoặc `note_id`).
    Result revoke(const std::string& id) override;

    // Chia sẻ ghi chú `id` trực tiếp cho `recipient` bằng E2EE (X25519 Diffie-Hellman + HKDF + AES-256-GCM).
    Result shareToUser(const std::string& id, const std::string& recipient) override;
    // Nhận và giải mã ghi chú E2EE từ `shareId`, lưu kết quả ra `outPath` (hủy khóa phiên ngay sau khi dùng).
    Result receive(const std::string& shareId, const std::string& outPath) override;
    // Thu hồi một chia sẻ E2EE theo `e2ee_share_id`.
    Result revokeE2eeShare(const std::string& e2ee_share_id);

private:
    http::ApiClient api_;
    bool low_cost_kdf_ = false;
    std::string token_;
    std::string user_;
    std::vector<std::uint8_t> master_key_;
    std::vector<std::uint8_t> e2ee_private_key_;
    std::vector<std::uint8_t> e2ee_public_key_;
};

}  // namespace secnote::client
