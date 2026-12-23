#pragma once

#include "client/api_client.h"
#include "note_service.h"

#include <cstdint>
#include <string>
#include <vector>

namespace secnote::client {

// Cài đặt NoteService giao tiếp với secnote_server qua HTTP.
// Dùng thẳng với runCli(service) trong cli.cpp mà không cần sửa giao diện dòng lệnh của nhóm.
class RemoteNoteService final : public NoteService {
public:
    explicit RemoteNoteService(std::string server_url = "http://127.0.0.1:8080",
                               bool low_cost_kdf = false);
    ~RemoteNoteService() override;

    // Đã nối thật qua HTTP tới AuthService trên server (/api/v1/auth/*).
    Result registerUser(const std::string& user, const std::string& pass) override;
    Result login(const std::string& user, const std::string& pass) override;
    void logout() override;
    std::string currentUser() const override;

    // Mã hóa AES-256-GCM ở client & gọi /api/v1/notes*.
    Result upload(const std::string& path) override;
    std::vector<Note> listNotes() const override;
    Result download(const std::string& id, const std::string& outPath) override;
    Result remove(const std::string& id) override;

    // Tạo/mở/thu hồi URL tạm thời Zero-Knowledge (#k= ở client).
    Result share(const std::string& id, int minutes, int maxViews) override;
    Result shareWithTtlSeconds(const std::string& id,
                               std::int64_t ttl_seconds,
                               int max_views,
                               bool require_auth = false);
    Result openUrl(const std::string& url, const std::string& outPath) override;
    Result revoke(const std::string& id) override;

    // TODO: Part 3 - Trao đổi khóa Diffie-Hellman (X25519) & chia sẻ E2EE.
    Result shareToUser(const std::string& id, const std::string& recipient) override;
    Result receive(const std::string& shareId, const std::string& outPath) override;

private:
    http::ApiClient api_;
    bool low_cost_kdf_ = false;
    std::string token_;
    std::string user_;
    std::vector<std::uint8_t> master_key_;
};

}  // namespace secnote::client
