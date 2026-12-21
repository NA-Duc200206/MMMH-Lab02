#include "mock_service.h"
#include <fstream>

namespace
{
const Result kNotFound{false, "Không tìm thấy ghi chú."};
const Result kTodo{false, "Chức năng chưa được triển khai."};
} // namespace

Result MockService::registerUser(const std::string &user, const std::string &pass)
{
    if (user.empty() || pass.empty())
        return {false, "Tên và mật khẩu không được rỗng."};
    if (!users_.emplace(user, pass).second)
        return {false, "Tên đã tồn tại."};
    return {true, "Đăng ký thành công."};
}

Result MockService::login(const std::string &user, const std::string &pass)
{
    auto it = users_.find(user);
    if (it == users_.end() || it->second != pass)
        return {false, "Sai tên hoặc mật khẩu."};
    current_ = user;
    return {true, "Đăng nhập thành công."};
}

void MockService::logout() { current_.clear(); }
std::string MockService::currentUser() const { return current_; }

MockService::Stored *MockService::find(const std::string &id)
{
    auto it = notes_.find(id);
    if (it == notes_.end() || it->second.owner != current_)
        return nullptr;
    return &it->second;
}

Result MockService::upload(const std::string &path)
{
    if (!std::ifstream(path, std::ios::binary))
        return {false, "Không mở được tệp."};
    const std::string id = std::to_string(nextId_++);
    const std::string name = path.substr(path.find_last_of("/\\") + 1);
    notes_[id] = {current_, {id, name, false}};
    return {true, "[Giả lập] Đã thêm ghi chú, ID = " + id};
}

std::vector<Note> MockService::listNotes() const
{
    std::vector<Note> out;
    for (const auto &[id, s] : notes_)
        if (s.owner == current_)
            out.push_back(s.note);
    return out;
}

Result MockService::download(const std::string &id, const std::string &)
{
    return find(id) ? kTodo : kNotFound;
}

Result MockService::remove(const std::string &id)
{
    if (!find(id))
        return kNotFound;
    notes_.erase(id);
    return {true, "Đã xóa ghi chú."};
}

Result MockService::share(const std::string &id, int, int)
{
    Stored *s = find(id);
    if (!s)
        return kNotFound;
    s->note.shared = true;
    return {true, "[Giả lập] URL: mock://share/" + id};
}

Result MockService::revoke(const std::string &id)
{
    Stored *s = find(id);
    if (!s)
        return kNotFound;
    if (!s->note.shared)
        return {false, "Ghi chú này chưa được chia sẻ."};
    s->note.shared = false;
    return {true, "Đã hủy chia sẻ."};
}

Result MockService::openUrl(const std::string &, const std::string &) { return kTodo; }
Result MockService::shareToUser(const std::string &, const std::string &) { return kTodo; }
Result MockService::receive(const std::string &, const std::string &) { return kTodo; }
