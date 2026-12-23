#include "auth_note_service.h"
#include "cli.h"
#include "mock_service.h"
#include "secret_file.h"
#include <exception>
#include <filesystem>
#include <iostream>

int main()
{
    try
    {
        // Thư mục chứa khóa bí mật và cơ sở dữ liệu, tương đối theo nơi chạy chương trình
        std::filesystem::create_directories("secrets");
        std::filesystem::create_directories("data");

        PasswordHasher hasher(loadOrCreateSecretFile("secrets/pepper.key"));
        TokenService tokens(loadOrCreateSecretFile("secrets/jwt.key"), 3600); // phiên sống 1 giờ
        UserStore store("data/notes.db");
        AuthService auth(store, hasher, tokens);

        MockService notes; // TODO: thay bằng cài đặt thật của phần ghi chú
        AuthNoteService service(notes, auth);
        runCli(service);
    }
    catch (const std::exception &e)
    {
        std::cerr << "Lỗi khởi tạo: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
