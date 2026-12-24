// ============================================================================
// File: cli.cpp — Giao diện dòng lệnh (Phần 3 — Giao diện điều khiển)
// Vai trò: Hiển thị menu tương tác cho khách (đăng ký/đăng nhập/mở link chia sẻ)
//          và người dùng đã đăng nhập (CRUD ghi chú, URL chia sẻ, E2EE) thông qua
//          interface trừu tượng `NoteService`.
// ============================================================================
#include "cli.h"
#include <iostream>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace
{
struct InputClosed
{
};

// Đọc một dòng từ stdin, ném InputClosed khi gặp EOF và cắt ký tự '\r' (CRLF).
std::string ask(const std::string &prompt)
{
    std::cout << prompt << std::flush;
    std::string line;
    if (!std::getline(std::cin, line))
        throw InputClosed{};
    if (!line.empty() && line.back() == '\r')
        line.pop_back();
    return line;
}

// ----------------------------------------------------------------------------
// askPassword
// - Cơ chế: Tạm tắt echo trên console (Windows: xóa cờ `ENABLE_ECHO_INPUT`;
//           POSIX: xóa cờ `ECHO` qua `termios`) để không lộ mật khẩu trên màn hình.
// - Bảo mật / Lưu ý: Lambda `restore()` luôn khôi phục trạng thái terminal kể cả
//                    khi gặp EOF hoặc ném ngoại lệ `InputClosed`.
// ----------------------------------------------------------------------------
std::string askPassword()
{
#ifdef _WIN32
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD old = 0;
    const bool tty = GetConsoleMode(in, &old);
    if (tty)
        SetConsoleMode(in, old & ~ENABLE_ECHO_INPUT);
    auto restore = [&]
    {
        if (tty)
            SetConsoleMode(in, old);
    };
#else
    termios old{};
    const bool tty = tcgetattr(STDIN_FILENO, &old) == 0;
    if (tty)
    {
        termios hidden = old;
        hidden.c_lflag &= ~ECHO;
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden);
    }
    auto restore = [&]
    {
        if (tty)
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
    };
#endif
    std::string pass;
    try
    {
        pass = ask("Mật khẩu: ");
    }
    catch (...)
    {
        restore();
        throw;
    }
    restore();
    std::cout << '\n';
    return pass;
}

// Đọc số nguyên dương tối đa 6 chữ số để tránh tràn số khi chuyển bằng std::stoi.
int askPositive(const std::string &prompt)
{
    while (true)
    {
        const std::string s = ask(prompt);
        if (!s.empty() && s.size() <= 6 && s.find_first_not_of("0123456789") == std::string::npos)
        {
            const int n = std::stoi(s);
            if (n > 0)
                return n;
        }
        std::cout << "Vui lòng nhập số nguyên dương (tối đa 6 chữ số).\n";
    }
}

void print(const Result &r) { std::cout << (r.ok ? "[OK] " : "[LỖI] ") << r.message << '\n'; }

void listNotes(const NoteService &s)
{
    const auto notes = s.listNotes();
    if (notes.empty())
        std::cout << "(Chưa có ghi chú)\n";
    for (const auto &n : notes)
        std::cout << "  " << n.id << " | " << n.name << (n.shared ? " | đang chia sẻ" : "") << '\n';
}

// Menu dành cho khách chưa đăng nhập; trả về false khi người dùng chọn 0 (Thoát).
bool guestMenu(NoteService &s)
{
    std::cout << "\n=== GHI CHÚ BẢO MẬT ===\n"
                 "1. Đăng ký\n2. Đăng nhập\n3. Mở URL chia sẻ\n0. Thoát\n";
    const std::string c = ask("Chọn: ");
    if (c == "0")
        return false;
    if (c == "1" || c == "2")
    {
        const std::string user = ask("Tên đăng nhập: ");
        const std::string pass = askPassword();
        print(c == "1" ? s.registerUser(user, pass) : s.login(user, pass));
    }
    else if (c == "3")
    {
        const std::string url = ask("URL: ");
        print(s.openUrl(url, ask("Lưu vào: ")));
    }
    else
    {
        std::cout << "Lựa chọn không hợp lệ.\n";
    }
    return true;
}

// Menu chính sau khi đã đăng nhập: gom đủ thao tác Phần 2 (1-4), Phần 4 (5-7) và Phần 3 E2EE (8-9).
void userMenu(NoteService &s)
{
    std::cout << "\n=== Xin chào, " << s.currentUser()
              << " ===\n"
                 "1. Tải ghi chú lên\n2. Liệt kê ghi chú\n3. Tải về và giải mã\n4. Xóa ghi chú\n"
                 "5. Tạo URL chia sẻ\n6. Hủy chia sẻ\n7. Mở URL chia sẻ\n"
                 "8. Gửi cho người dùng khác (E2E)\n9. Nhận ghi chú E2E\n0. Đăng xuất\n";
    const std::string c = ask("Chọn: ");
    if (c == "0")
        s.logout();
    else if (c == "1")
        print(s.upload(ask("Đường dẫn tệp: ")));
    else if (c == "2")
        listNotes(s);
    else if (c == "3")
    {
        const std::string id = ask("ID: ");
        print(s.download(id, ask("Lưu vào: ")));
    }
    else if (c == "4")
    {
        const std::string id = ask("ID: ");
        if (ask("Xóa thật? (y/N): ") == "y")
            print(s.remove(id));
    }
    else if (c == "5")
    {
        const std::string id = ask("ID: ");
        const int minutes = askPositive("Hết hạn sau (phút): ");
        print(s.share(id, minutes, askPositive("Số lượt truy cập tối đa: ")));
    }
    else if (c == "6")
        print(s.revoke(ask("ID: ")));
    else if (c == "7")
    {
        const std::string url = ask("URL: ");
        print(s.openUrl(url, ask("Lưu vào: ")));
    }
    else if (c == "8")
    {
        const std::string id = ask("ID: ");
        print(s.shareToUser(id, ask("Người nhận: ")));
    }
    else if (c == "9")
    {
        const std::string id = ask("Mã chia sẻ: ");
        print(s.receive(id, ask("Lưu vào: ")));
    }
    else
        std::cout << "Lựa chọn không hợp lệ.\n";
}
} // namespace

// Vòng lặp chính của CLI: bật UTF-8 trên Windows, điều phối menu khách/người dùng và bắt EOF qua InputClosed.
void runCli(NoteService &s)
{
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
#endif
    try
    {
        while (true)
        {
            if (!s.currentUser().empty())
                userMenu(s);
            else if (!guestMenu(s))
                break;
        }
    }
    catch (const InputClosed &)
    {
        std::cout << '\n';
    }
}
