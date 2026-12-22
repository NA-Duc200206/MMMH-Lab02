#pragma once
#include "auth_service.h"
#include "note_service.h"

// Lớp bọc: phần đăng ký, đăng nhập, phiên làm việc dùng AuthService (Argon2id + JWT + SQLite),
// phần ghi chú chuyển tiếp cho một NoteService khác (hiện là MockService, sau này là cài đặt thật).
// CLI vẫn chỉ biết đến NoteService nên không cần sửa.
//
// Token JWT được giữ bên trong lớp này. Mỗi lần CLI hỏi currentUser() hoặc gọi một thao tác ghi chú,
// token được kiểm tra lại (chữ ký, hạn dùng, đã thu hồi chưa), nên phiên hết hạn là bị đá ra ngay.
class AuthNoteService : public NoteService
{
  public:
    AuthNoteService(NoteService &notes, AuthService &auth);

    Result registerUser(const std::string &user, const std::string &pass) override;
    Result login(const std::string &user, const std::string &pass) override;
    void logout() override;
    std::string currentUser() const override;

    // Các thao tác dưới đây yêu cầu đã đăng nhập (phiên còn hạn), nếu không trả về lỗi
    Result upload(const std::string &path) override;
    std::vector<Note> listNotes() const override;
    Result download(const std::string &id, const std::string &outPath) override;
    Result remove(const std::string &id) override;
    Result share(const std::string &id, int minutes, int maxViews) override;
    Result revoke(const std::string &id) override;
    Result shareToUser(const std::string &id, const std::string &recipient) override;
    Result receive(const std::string &shareId, const std::string &outPath) override;

    // Mở URL chia sẻ không bắt buộc đăng nhập ở tầng này, việc kiểm tra hạn và lượt truy cập
    // thuộc phần chia sẻ URL của nhóm
    Result openUrl(const std::string &url, const std::string &outPath) override;

  private:
    // Báo cho phần ghi chú biết ai đang đăng nhập. Hiện MockService chỉ biết người dùng qua
    // register/login nên dùng mật khẩu giả "-" (mock không lưu mật khẩu thật của bạn).
    // XÓA hàm này khi phần ghi chú thật nhận danh tính người dùng theo cách khác.
    void bindNotesUser(const std::string &user);
    bool loggedIn() const { return !currentUser().empty(); }
    static Result notLoggedIn() { return {false, "Bạn cần đăng nhập."}; }

    NoteService &notes_;
    AuthService &auth_;
    mutable std::string token_;
    mutable std::string user_;
};
