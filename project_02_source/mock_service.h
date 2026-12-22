#pragma once
#include "note_service.h"
#include <map>

// GIẢ LẬP để chạy thử giao diện: dữ liệu nằm trong RAM, KHÔNG mã hóa,
// KHÔNG kiểm tra hạn/lượt truy cập. Thay bằng cài đặt thật trước khi nộp.
class MockService : public NoteService
{
  public:
    Result registerUser(const std::string &user, const std::string &pass) override;
    Result login(const std::string &user, const std::string &pass) override;
    void logout() override;
    std::string currentUser() const override;
    Result upload(const std::string &path) override;
    std::vector<Note> listNotes() const override;
    Result download(const std::string &id, const std::string &outPath) override;
    Result remove(const std::string &id) override;
    Result share(const std::string &id, int minutes, int maxViews) override;
    Result openUrl(const std::string &url, const std::string &outPath) override;
    Result revoke(const std::string &id) override;
    Result shareToUser(const std::string &id, const std::string &recipient) override;
    Result receive(const std::string &shareId, const std::string &outPath) override;

  private:
    struct Stored
    {
        std::string owner;
        Note note;
    };
    std::map<std::string, std::string> users_;
    std::map<std::string, Stored> notes_;
    std::string current_;
    int nextId_ = 1;
    Stored *find(const std::string &id); // chỉ trả về ghi chú của người đang đăng nhập
};
