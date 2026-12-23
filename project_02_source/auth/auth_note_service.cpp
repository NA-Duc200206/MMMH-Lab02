#include "auth_note_service.h"

AuthNoteService::AuthNoteService(NoteService &notes, AuthService &auth) : notes_(notes), auth_(auth) {}

Result AuthNoteService::registerUser(const std::string &user, const std::string &pass)
{
    AuthResult r = auth_.registerUser(user, pass);
    return {r.ok, r.message};
}

Result AuthNoteService::login(const std::string &user, const std::string &pass)
{
    AuthResult r = auth_.login(user, pass);
    if (!r.ok)
        return {false, r.message};

    logout(); // dọn phiên cũ nếu đang có người khác đăng nhập
    token_ = r.token;
    // Lấy tên đúng như lúc đăng ký (đăng nhập không phân biệt hoa thường)
    auto session = auth_.verifyToken(token_);
    user_ = session ? session->username : user;
    bindNotesUser(user_);
    return {true, r.message};
}

void AuthNoteService::logout()
{
    if (!token_.empty())
        auth_.logout(token_);
    token_.clear();
    user_.clear();
    notes_.logout();
}

std::string AuthNoteService::currentUser() const
{
    if (token_.empty())
        return "";
    auto session = auth_.verifyToken(token_);
    if (!session)
    {
        // Token hết hạn hoặc bị thu hồi: xóa phiên
        token_.clear();
        user_.clear();
        notes_.logout();
        return "";
    }
    return session->username;
}

void AuthNoteService::bindNotesUser(const std::string &user)
{
    notes_.registerUser(user, "-"); // lần sau sẽ báo "đã tồn tại", bỏ qua
    notes_.login(user, "-");
}

Result AuthNoteService::upload(const std::string &path)
{
    return loggedIn() ? notes_.upload(path) : notLoggedIn();
}

std::vector<Note> AuthNoteService::listNotes() const
{
    return loggedIn() ? notes_.listNotes() : std::vector<Note>{};
}

Result AuthNoteService::download(const std::string &id, const std::string &outPath)
{
    return loggedIn() ? notes_.download(id, outPath) : notLoggedIn();
}

Result AuthNoteService::remove(const std::string &id)
{
    return loggedIn() ? notes_.remove(id) : notLoggedIn();
}

Result AuthNoteService::share(const std::string &id, int minutes, int maxViews)
{
    return loggedIn() ? notes_.share(id, minutes, maxViews) : notLoggedIn();
}

Result AuthNoteService::revoke(const std::string &id)
{
    return loggedIn() ? notes_.revoke(id) : notLoggedIn();
}

Result AuthNoteService::shareToUser(const std::string &id, const std::string &recipient)
{
    return loggedIn() ? notes_.shareToUser(id, recipient) : notLoggedIn();
}

Result AuthNoteService::receive(const std::string &shareId, const std::string &outPath)
{
    return loggedIn() ? notes_.receive(shareId, outPath) : notLoggedIn();
}

Result AuthNoteService::openUrl(const std::string &url, const std::string &outPath)
{
    return notes_.openUrl(url, outPath);
}
