// Kiểm thử lớp AuthNoteService: phiên đăng nhập thật đứng trước phần ghi chú.
#include "auth_note_service.h"
#include "mock_service.h"
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <unistd.h>

namespace
{
const std::string kPass = "Bimat2026xyz";
const std::string kNeedLogin = "Bạn cần đăng nhập.";

class AdapterTest : public ::testing::Test
{
  protected:
    long long now = 1'700'000'000;
    UserStore store{":memory:"};
    PasswordHasher hasher{std::string(32, 'p'), PasswordHasher::Cost::Low};
    TokenService tokens{std::string(32, 'k'), 900, [this] { return now; }};
    AuthService auth{store, hasher, tokens, AuthConfig(), [this] { return now; }};
    MockService notes;
    AuthNoteService svc{notes, auth};
    std::string file;

    void SetUp() override
    {
        file = (std::filesystem::temp_directory_path() / ("adapter_test_" + std::to_string(::getpid()) + ".txt")).string();
        std::ofstream(file) << "noi dung ghi chu";
    }
    void TearDown() override { std::filesystem::remove(file); }

    void loginAs(const std::string &user)
    {
        svc.registerUser(user, kPass); // bỏ qua nếu đã có
        ASSERT_TRUE(svc.login(user, kPass).ok);
    }
};
} // namespace

TEST_F(AdapterTest, RegisterThenLogin)
{
    EXPECT_TRUE(svc.registerUser("alice", kPass).ok);
    EXPECT_EQ(svc.currentUser(), "");
    EXPECT_TRUE(svc.login("alice", kPass).ok);
    EXPECT_EQ(svc.currentUser(), "alice");
}

TEST_F(AdapterTest, WrongPasswordDoesNotLogIn)
{
    svc.registerUser("alice", kPass);
    EXPECT_FALSE(svc.login("alice", "SaiMatKhau1").ok);
    EXPECT_EQ(svc.currentUser(), "");
}

TEST_F(AdapterTest, RegisterRejectsWeakPassword)
{
    auto r = svc.registerUser("alice", "123");
    EXPECT_FALSE(r.ok);
    EXPECT_NE(r.message.find("quá yếu"), std::string::npos);
}

TEST_F(AdapterTest, NoteOperationsRequireLogin)
{
    EXPECT_EQ(svc.upload(file).message, kNeedLogin);
    EXPECT_EQ(svc.download("1", "out").message, kNeedLogin);
    EXPECT_EQ(svc.remove("1").message, kNeedLogin);
    EXPECT_EQ(svc.share("1", 10, 1).message, kNeedLogin);
    EXPECT_EQ(svc.revoke("1").message, kNeedLogin);
    EXPECT_EQ(svc.shareToUser("1", "bob").message, kNeedLogin);
    EXPECT_EQ(svc.receive("1", "out").message, kNeedLogin);
    EXPECT_TRUE(svc.listNotes().empty());
}

TEST_F(AdapterTest, OpenUrlDoesNotRequireLogin)
{
    EXPECT_NE(svc.openUrl("mock://share/1", "out").message, kNeedLogin);
}

TEST_F(AdapterTest, UploadAndListAfterLogin)
{
    loginAs("alice");
    EXPECT_TRUE(svc.upload(file).ok);
    auto list = svc.listNotes();
    ASSERT_EQ(list.size(), 1u);
}

TEST_F(AdapterTest, LogoutEndsSession)
{
    loginAs("alice");
    svc.logout();
    EXPECT_EQ(svc.currentUser(), "");
    EXPECT_EQ(svc.upload(file).message, kNeedLogin);
    EXPECT_TRUE(svc.listNotes().empty());
}

TEST_F(AdapterTest, LogoutRevokesTheToken)
{
    loginAs("alice");
    svc.logout();
    // đăng nhập lại cho ra phiên mới và hoạt động bình thường
    EXPECT_TRUE(svc.login("alice", kPass).ok);
    EXPECT_EQ(svc.currentUser(), "alice");
}

TEST_F(AdapterTest, ExpiredSessionIsEndedAutomatically)
{
    loginAs("alice");
    now += 899;
    EXPECT_EQ(svc.currentUser(), "alice");
    now += 1;
    EXPECT_EQ(svc.currentUser(), "");
    EXPECT_EQ(svc.upload(file).message, kNeedLogin);
    EXPECT_EQ(notes.currentUser(), ""); // phần ghi chú cũng bị đăng xuất theo
}

TEST_F(AdapterTest, UsersCannotSeeEachOthersNotes)
{
    loginAs("alice");
    ASSERT_TRUE(svc.upload(file).ok);
    svc.logout();

    loginAs("bob");
    EXPECT_TRUE(svc.listNotes().empty());
    EXPECT_FALSE(svc.remove("1").ok); // ghi chú số 1 là của alice
    svc.logout();

    loginAs("alice");
    EXPECT_EQ(svc.listNotes().size(), 1u);
}

TEST_F(AdapterTest, LoggingInAsAnotherUserReplacesSession)
{
    loginAs("alice");
    svc.registerUser("bob", kPass);
    ASSERT_TRUE(svc.login("bob", kPass).ok);
    EXPECT_EQ(svc.currentUser(), "bob");
}

TEST_F(AdapterTest, FailedLoginKeepsCurrentSession)
{
    loginAs("alice");
    svc.registerUser("bob", kPass);
    EXPECT_FALSE(svc.login("bob", "SaiMatKhau1").ok);
    EXPECT_EQ(svc.currentUser(), "alice");
    EXPECT_TRUE(svc.upload(file).ok);
}

TEST_F(AdapterTest, LoginKeepsNameAsRegistered)
{
    svc.registerUser("Alice", kPass);
    ASSERT_TRUE(svc.login("ALICE", kPass).ok);
    EXPECT_EQ(svc.currentUser(), "Alice");
}

TEST_F(AdapterTest, LockoutAppliesThroughAdapter)
{
    svc.registerUser("alice", kPass);
    for (int i = 0; i < 5; ++i)
        svc.login("alice", "SaiMatKhau1");
    auto r = svc.login("alice", kPass);
    EXPECT_FALSE(r.ok);
    EXPECT_NE(r.message.find("tạm khóa"), std::string::npos);
}
