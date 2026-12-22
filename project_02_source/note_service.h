#pragma once
#include <string>
#include <vector>

struct Result
{
    bool ok;
    std::string message;
};
struct Note
{
    std::string id, name;
    bool shared;
};

// Ranh giới giữa giao diện và phần xử lý. Cài đặt thật (mã hóa AES,
// gọi server, JWT) chỉ cần kế thừa lớp này, không phải sửa CLI.
class NoteService
{
  public:
    virtual ~NoteService() = default;
    virtual Result registerUser(const std::string &user, const std::string &pass) = 0;
    virtual Result login(const std::string &user, const std::string &pass) = 0;
    virtual void logout() = 0;
    virtual std::string currentUser() const = 0; // rỗng nếu chưa đăng nhập

    virtual Result upload(const std::string &path) = 0;
    virtual std::vector<Note> listNotes() const = 0;
    virtual Result download(const std::string &id, const std::string &outPath) = 0;
    virtual Result remove(const std::string &id) = 0;

    virtual Result share(const std::string &id, int minutes, int maxViews) = 0;
    virtual Result openUrl(const std::string &url, const std::string &outPath) = 0;
    virtual Result revoke(const std::string &id) = 0;

    virtual Result shareToUser(const std::string &id, const std::string &recipient) = 0;
    virtual Result receive(const std::string &shareId, const std::string &outPath) = 0;
};
