// Kiểm thử phần xác thực: đăng ký, đăng nhập, băm mật khẩu, JWT, khóa tạm, lưu bền vững.
#include "auth_service.h"
#include "secret_file.h"
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <sodium.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace
{
const std::string kPass = "Bimat2026xyz";

std::string b64(const std::string &s)
{
    std::string out(sodium_base64_ENCODED_LEN(s.size(), sodium_base64_VARIANT_URLSAFE_NO_PADDING), '\0');
    sodium_bin2base64(&out[0], out.size(), reinterpret_cast<const unsigned char *>(s.data()), s.size(),
                      sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    out.resize(std::char_traits<char>::length(out.c_str()));
    return out;
}

std::string unb64(const std::string &s)
{
    std::string buf(s.size(), '\0');
    std::size_t len = 0;
    sodium_base642bin(reinterpret_cast<unsigned char *>(&buf[0]), buf.size(), s.data(), s.size(), nullptr, &len,
                      nullptr, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    buf.resize(len);
    return buf;
}

// tách token thành 3 phần header, payload, signature
std::vector<std::string> parts(const std::string &token)
{
    std::vector<std::string> v;
    std::size_t start = 0;
    for (;;)
    {
        auto p = token.find('.', start);
        if (p == std::string::npos)
        {
            v.push_back(token.substr(start));
            return v;
        }
        v.push_back(token.substr(start, p - start));
        start = p + 1;
    }
}

struct TempDir
{
    std::filesystem::path path;
    TempDir()
    {
        path = std::filesystem::temp_directory_path() / ("auth_test_" + std::to_string(::getpid()) + "_" +
                                                         std::to_string(std::rand()));
        std::filesystem::create_directories(path);
    }
    ~TempDir() { std::filesystem::remove_all(path); }
};

class AuthTest : public ::testing::Test
{
  protected:
    long long now = 1'700'000'000;
    UserStore store{":memory:"};
    PasswordHasher hasher{std::string(32, 'p'), PasswordHasher::Cost::Low};
    TokenService tokens{std::string(32, 'k'), 900, [this] { return now; }};
    AuthService auth{store, hasher, tokens, AuthConfig(), [this] { return now; }};

    void registerAlice() { ASSERT_TRUE(auth.registerUser("alice", kPass).ok); }
};
} // namespace

// ---------- Đăng ký ----------

TEST_F(AuthTest, RegisterSuccess)
{
    auto r = auth.registerUser("alice", kPass);
    EXPECT_TRUE(r.ok) << r.message;
    EXPECT_TRUE(store.findUser("alice").has_value());
}

TEST_F(AuthTest, RegisterDuplicateUsername)
{
    registerAlice();
    auto r = auth.registerUser("alice", "KhacMatKhau456");
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.message, "Tên đã tồn tại.");
}

TEST_F(AuthTest, RegisterDuplicateIsCaseInsensitive)
{
    registerAlice();
    EXPECT_FALSE(auth.registerUser("ALICE", kPass).ok);
    EXPECT_FALSE(auth.registerUser("Alice", kPass).ok);
}

TEST_F(AuthTest, RegisterEmptyFields)
{
    EXPECT_FALSE(auth.registerUser("", kPass).ok);
    EXPECT_FALSE(auth.registerUser("alice", "").ok);
    EXPECT_FALSE(auth.registerUser("", "").ok);
}

TEST_F(AuthTest, RegisterRejectsBadUsernames)
{
    EXPECT_FALSE(auth.registerUser("ab", kPass).ok);                       // quá ngắn
    EXPECT_FALSE(auth.registerUser(std::string(33, 'a'), kPass).ok);       // quá dài
    EXPECT_FALSE(auth.registerUser("al ice", kPass).ok);                   // có khoảng trắng
    EXPECT_FALSE(auth.registerUser("alice\"", kPass).ok);                  // có dấu nháy
    EXPECT_FALSE(auth.registerUser("a'; DROP TABLE users;--", kPass).ok);  // thử SQL injection
    EXPECT_FALSE(auth.registerUser("người_dùng", kPass).ok);               // ký tự ngoài ASCII
    EXPECT_FALSE(auth.registerUser(std::string("ali\0ce", 6), kPass).ok);  // byte NUL
}

TEST_F(AuthTest, RegisterRejectsWeakPasswords)
{
    EXPECT_FALSE(auth.registerUser("alice", "Ab1").ok);           // quá ngắn
    EXPECT_FALSE(auth.registerUser("alice", "chicochuxyz").ok);   // thiếu chữ số
    EXPECT_FALSE(auth.registerUser("alice", "1234567890").ok);    // thiếu chữ cái
    EXPECT_FALSE(auth.registerUser("alice12345", "alice12345").ok); // trùng tên
    EXPECT_FALSE(auth.registerUser("bob", "Password123").ok);     // mật khẩu phổ biến
    EXPECT_FALSE(store.findUser("alice").has_value());
}

TEST_F(AuthTest, RegisterRejectsTooLongPassword)
{
    EXPECT_FALSE(auth.registerUser("alice", std::string(129, 'a') + "1").ok);
    EXPECT_TRUE(auth.registerUser("alice", std::string(127, 'a') + "1").ok);
}

TEST_F(AuthTest, RegisterAcceptsVietnamesePassword)
{
    EXPECT_TRUE(auth.registerUser("alice", "Mậtkhẩu2026").ok);
    EXPECT_TRUE(auth.login("alice", "Mậtkhẩu2026").ok);
}

// ---------- Băm mật khẩu ----------

TEST_F(AuthTest, StoredHashIsNotThePassword)
{
    registerAlice();
    auto rec = store.findUser("alice");
    ASSERT_TRUE(rec.has_value());
    EXPECT_NE(rec->passwordHash, kPass);
    EXPECT_EQ(rec->passwordHash.rfind("$argon2id$", 0), 0u);
    EXPECT_EQ(rec->passwordHash.find(kPass), std::string::npos);
}

TEST_F(AuthTest, SamePasswordGivesDifferentHashes)
{
    ASSERT_TRUE(auth.registerUser("alice", kPass).ok);
    ASSERT_TRUE(auth.registerUser("bob", kPass).ok);
    EXPECT_NE(store.findUser("alice")->passwordHash, store.findUser("bob")->passwordHash);
}

TEST_F(AuthTest, PepperIsRequiredToVerify)
{
    registerAlice();
    const std::string stored = store.findUser("alice")->passwordHash;
    PasswordHasher otherPepper(std::string(32, 'x'), PasswordHasher::Cost::Low);
    EXPECT_TRUE(hasher.verify(stored, kPass));
    EXPECT_FALSE(otherPepper.verify(stored, kPass));
}

TEST_F(AuthTest, HasherRejectsGarbageAndWrongPassword)
{
    const std::string h = hasher.hash(kPass);
    EXPECT_TRUE(hasher.verify(h, kPass));
    EXPECT_FALSE(hasher.verify(h, kPass + "x"));
    EXPECT_FALSE(hasher.verify("", kPass));
    EXPECT_FALSE(hasher.verify("khong-phai-hash", kPass));
    EXPECT_FALSE(hasher.verify(std::string(500, 'a'), kPass));
}

TEST(PasswordHasherTest, RejectsShortPepper)
{
    EXPECT_THROW(PasswordHasher("ngan", PasswordHasher::Cost::Low), std::invalid_argument);
}

TEST(PasswordHasherTest, NeedsRehashWhenCostIsLower)
{
    PasswordHasher low(std::string(32, 'p'), PasswordHasher::Cost::Low);
    PasswordHasher moderate(std::string(32, 'p'), PasswordHasher::Cost::Moderate);
    const std::string h = low.hash(kPass);
    EXPECT_FALSE(low.needsRehash(h));
    EXPECT_TRUE(moderate.needsRehash(h));
    EXPECT_TRUE(moderate.needsRehash("khong-phai-hash"));
}

// ---------- Đăng nhập ----------

TEST_F(AuthTest, LoginSuccessReturnsUsableToken)
{
    registerAlice();
    auto r = auth.login("alice", kPass);
    ASSERT_TRUE(r.ok) << r.message;
    EXPECT_FALSE(r.token.empty());
    auto s = auth.verifyToken(r.token);
    ASSERT_TRUE(s.has_value());
    EXPECT_EQ(s->username, "alice");
    EXPECT_EQ(s->expiresAt, now + 900);
}

TEST_F(AuthTest, LoginWrongPassword)
{
    registerAlice();
    auto r = auth.login("alice", "SaiMatKhau1");
    EXPECT_FALSE(r.ok);
    EXPECT_TRUE(r.token.empty());
}

TEST_F(AuthTest, UnknownUserAndWrongPasswordLookTheSame)
{
    registerAlice();
    auto wrong = auth.login("alice", "SaiMatKhau1");
    auto unknown = auth.login("khongco", "SaiMatKhau1");
    EXPECT_FALSE(unknown.ok);
    EXPECT_EQ(wrong.message, unknown.message);
}

TEST_F(AuthTest, LoginEmptyFields)
{
    registerAlice();
    EXPECT_FALSE(auth.login("", kPass).ok);
    EXPECT_FALSE(auth.login("alice", "").ok);
}

TEST_F(AuthTest, LoginIsCaseInsensitiveForUsernameAndUsesStoredName)
{
    registerAlice();
    auto r = auth.login("ALICE", kPass);
    ASSERT_TRUE(r.ok);
    EXPECT_EQ(auth.verifyToken(r.token)->username, "alice");
}

TEST_F(AuthTest, PasswordIsCaseSensitive)
{
    registerAlice();
    EXPECT_FALSE(auth.login("alice", "bimat2026xyz").ok);
}

TEST_F(AuthTest, SqlInjectionAttemptsFail)
{
    registerAlice();
    EXPECT_FALSE(auth.login("alice' OR '1'='1", kPass).ok);
    EXPECT_FALSE(auth.login("alice", "' OR '1'='1").ok);
    EXPECT_FALSE(auth.login("alice'--", kPass).ok);
    EXPECT_TRUE(store.findUser("alice").has_value()); // bảng users vẫn nguyên vẹn
    EXPECT_TRUE(auth.login("alice", kPass).ok);
}

TEST_F(AuthTest, LockoutAfterRepeatedFailures)
{
    registerAlice();
    for (int i = 0; i < 5; ++i)
        EXPECT_FALSE(auth.login("alice", "SaiMatKhau1").ok);

    // đang bị khóa: ngay cả mật khẩu đúng cũng bị từ chối
    auto locked = auth.login("alice", kPass);
    EXPECT_FALSE(locked.ok);
    EXPECT_NE(locked.message.find("tạm khóa"), std::string::npos);

    now += 299;
    EXPECT_FALSE(auth.login("alice", kPass).ok);

    now += 1; // đủ 300 giây
    EXPECT_TRUE(auth.login("alice", kPass).ok);
}

TEST_F(AuthTest, SuccessfulLoginResetsFailureCounter)
{
    registerAlice();
    for (int i = 0; i < 4; ++i)
        EXPECT_FALSE(auth.login("alice", "SaiMatKhau1").ok);
    EXPECT_TRUE(auth.login("alice", kPass).ok);
    for (int i = 0; i < 4; ++i)
        EXPECT_FALSE(auth.login("alice", "SaiMatKhau1").ok);
    EXPECT_TRUE(auth.login("alice", kPass).ok); // vẫn chưa bị khóa vì bộ đếm đã được đặt lại
}

TEST_F(AuthTest, LockoutOnlyAffectsThatAccount)
{
    registerAlice();
    ASSERT_TRUE(auth.registerUser("bob", kPass).ok);
    for (int i = 0; i < 5; ++i)
        auth.login("alice", "SaiMatKhau1");
    EXPECT_TRUE(auth.login("bob", kPass).ok);
}

TEST_F(AuthTest, LoginUpgradesWeakHash)
{
    // Tạo tài khoản bằng hasher chi phí thấp rồi đăng nhập bằng hasher chi phí cao hơn thì hash phải được nâng cấp
    PasswordHasher moderate(std::string(32, 'p'), PasswordHasher::Cost::Moderate);
    AuthService strict(store, moderate, tokens, AuthConfig(), [this] { return now; });
    registerAlice();
    const std::string before = store.findUser("alice")->passwordHash;
    ASSERT_TRUE(strict.login("alice", kPass).ok);
    const std::string after = store.findUser("alice")->passwordHash;
    EXPECT_NE(before, after);
    EXPECT_FALSE(moderate.needsRehash(after));
    EXPECT_TRUE(strict.login("alice", kPass).ok);
}

// ---------- Token (JWT) ----------

TEST_F(AuthTest, TokenHasThreeParts)
{
    auto t = tokens.issue("alice");
    EXPECT_EQ(parts(t).size(), 3u);
    EXPECT_EQ(unb64(parts(t)[0]), "{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
}

TEST_F(AuthTest, ValidTokenVerifies)
{
    auto v = tokens.verify(tokens.issue("alice"));
    ASSERT_TRUE(v.ok());
    EXPECT_EQ(v.claims.subject, "alice");
    EXPECT_EQ(v.claims.issuedAt, now);
    EXPECT_EQ(v.claims.expiresAt, now + 900);
    EXPECT_EQ(v.claims.id.size(), 32u);
}

TEST_F(AuthTest, TokenIdsAreUnique)
{
    EXPECT_NE(tokens.verify(tokens.issue("alice")).claims.id, tokens.verify(tokens.issue("alice")).claims.id);
}

TEST_F(AuthTest, ExpiredTokenIsRejected)
{
    auto t = tokens.issue("alice");
    now += 899;
    EXPECT_TRUE(tokens.verify(t).ok());
    now += 1; // đúng thời điểm exp
    EXPECT_EQ(tokens.verify(t).error, TokenError::Expired);
    now += 10'000;
    EXPECT_EQ(tokens.verify(t).error, TokenError::Expired);
}

TEST_F(AuthTest, TamperedPayloadIsRejected)
{
    auto p = parts(tokens.issue("alice"));
    std::string payload = unb64(p[1]);
    auto pos = payload.find("alice");
    ASSERT_NE(pos, std::string::npos);
    payload.replace(pos, 5, "admin");
    EXPECT_EQ(tokens.verify(p[0] + "." + b64(payload) + "." + p[2]).error, TokenError::BadSignature);
}

TEST_F(AuthTest, ExtendedExpiryIsRejected)
{
    auto p = parts(tokens.issue("alice"));
    std::string payload = unb64(p[1]);
    auto pos = payload.find("\"exp\":");
    ASSERT_NE(pos, std::string::npos);
    payload.replace(pos + 6, 10, "9999999999");
    EXPECT_EQ(tokens.verify(p[0] + "." + b64(payload) + "." + p[2]).error, TokenError::BadSignature);
}

TEST_F(AuthTest, TamperedSignatureIsRejected)
{
    auto p = parts(tokens.issue("alice"));
    std::string sig = unb64(p[2]);
    sig[0] = static_cast<char>(sig[0] ^ 0x01);
    EXPECT_EQ(tokens.verify(p[0] + "." + p[1] + "." + b64(sig)).error, TokenError::BadSignature);
    EXPECT_FALSE(tokens.verify(p[0] + "." + p[1] + ".").ok());
}

TEST_F(AuthTest, TokenSignedWithAnotherKeyIsRejected)
{
    TokenService other(std::string(32, 'z'), 900, [this] { return now; });
    EXPECT_EQ(tokens.verify(other.issue("alice")).error, TokenError::BadSignature);
}

TEST_F(AuthTest, AlgNoneAttackIsRejected)
{
    auto p = parts(tokens.issue("alice"));
    const std::string none = b64("{\"alg\":\"none\",\"typ\":\"JWT\"}");
    EXPECT_EQ(tokens.verify(none + "." + p[1] + ".").error, TokenError::BadHeader);
    EXPECT_EQ(tokens.verify(none + "." + p[1] + "." + p[2]).error, TokenError::BadHeader);
    const std::string hs512 = b64("{\"alg\":\"HS512\",\"typ\":\"JWT\"}");
    EXPECT_EQ(tokens.verify(hs512 + "." + p[1] + "." + p[2]).error, TokenError::BadHeader);
}

TEST_F(AuthTest, MalformedTokensAreRejected)
{
    const char *bad[] = {"", ".", "..", "a.b", "a.b.c.d", "abc", "!!!.@@@.###", "....."};
    for (const char *t : bad)
        EXPECT_FALSE(tokens.verify(t).ok()) << t;
    EXPECT_FALSE(tokens.verify(std::string(5000, 'a')).ok());
    EXPECT_FALSE(auth.verifyToken("").has_value());
}

TEST_F(AuthTest, IssueRejectsUnsafeSubject)
{
    EXPECT_THROW(tokens.issue(""), std::invalid_argument);
    EXPECT_THROW(tokens.issue("a\",\"exp\":9"), std::invalid_argument);
    EXPECT_THROW(tokens.issue("a b"), std::invalid_argument);
}

TEST(TokenServiceTest, RejectsWeakConfig)
{
    EXPECT_THROW(TokenService("ngan", 900), std::invalid_argument);
    EXPECT_THROW(TokenService(std::string(32, 'k'), 0), std::invalid_argument);
}

// ---------- Đăng xuất và thu hồi ----------

TEST_F(AuthTest, LogoutRevokesToken)
{
    registerAlice();
    auto r = auth.login("alice", kPass);
    ASSERT_TRUE(auth.verifyToken(r.token).has_value());
    EXPECT_TRUE(auth.logout(r.token).ok);
    EXPECT_FALSE(auth.verifyToken(r.token).has_value());
}

TEST_F(AuthTest, LogoutOnlyRevokesThatSession)
{
    registerAlice();
    auto t1 = auth.login("alice", kPass).token;
    auto t2 = auth.login("alice", kPass).token;
    auth.logout(t1);
    EXPECT_FALSE(auth.verifyToken(t1).has_value());
    EXPECT_TRUE(auth.verifyToken(t2).has_value());
}

TEST_F(AuthTest, LogoutWithInvalidTokenFails)
{
    EXPECT_FALSE(auth.logout("khong.phai.token").ok);
    EXPECT_FALSE(auth.logout("").ok);
}

TEST_F(AuthTest, TokenOfUnknownUserIsRejected)
{
    // token ký đúng khóa nhưng tài khoản chưa từng tồn tại
    EXPECT_FALSE(auth.verifyToken(tokens.issue("ghost")).has_value());
}

TEST_F(AuthTest, ExpiredTokenFailsVerifyAndLogout)
{
    registerAlice();
    auto t = auth.login("alice", kPass).token;
    now += 900;
    EXPECT_FALSE(auth.verifyToken(t).has_value());
    EXPECT_FALSE(auth.logout(t).ok);
}

// ---------- Lưu bền vững và tệp bí mật ----------

TEST(PersistenceTest, AccountsAndRevocationsSurviveRestart)
{
    TempDir dir;
    const std::string db = (dir.path / "auth.db").string();
    long long now = 1'700'000'000;
    auto clock = [&] { return now; };
    PasswordHasher hasher(std::string(32, 'p'), PasswordHasher::Cost::Low);
    TokenService tokens(std::string(32, 'k'), 900, clock);

    std::string live, revoked;
    {
        UserStore store(db);
        AuthService auth(store, hasher, tokens, AuthConfig(), clock);
        ASSERT_TRUE(auth.registerUser("alice", kPass).ok);
        live = auth.login("alice", kPass).token;
        revoked = auth.login("alice", kPass).token;
        ASSERT_TRUE(auth.logout(revoked).ok);
    }
    {
        UserStore store(db); // mở lại như thể chương trình vừa khởi động lại
        AuthService auth(store, hasher, tokens, AuthConfig(), clock);
        EXPECT_TRUE(auth.login("alice", kPass).ok);
        EXPECT_FALSE(auth.login("alice", "SaiMatKhau1").ok);
        EXPECT_FALSE(auth.registerUser("alice", kPass).ok);
        EXPECT_TRUE(auth.verifyToken(live).has_value());
        EXPECT_FALSE(auth.verifyToken(revoked).has_value());
    }
}

TEST(PersistenceTest, DatabaseFileHoldsNoPlaintextPassword)
{
    TempDir dir;
    const std::string db = (dir.path / "auth.db").string();
    PasswordHasher hasher(std::string(32, 'p'), PasswordHasher::Cost::Low);
    TokenService tokens(std::string(32, 'k'));
    {
        UserStore store(db);
        AuthService auth(store, hasher, tokens);
        ASSERT_TRUE(auth.registerUser("alice", "DauhieuBimat777").ok);
    }
    for (const auto &entry : std::filesystem::directory_iterator(dir.path))
    {
        std::ifstream f(entry.path(), std::ios::binary);
        std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        EXPECT_EQ(content.find("DauhieuBimat777"), std::string::npos) << entry.path();
    }
}

TEST(SecretFileTest, CreatedWithOwnerOnlyPermissionsAndReusedNextTime)
{
    TempDir dir;
    const std::string path = (dir.path / "jwt.key").string();
    const std::string a = loadOrCreateSecretFile(path, 32);
    EXPECT_EQ(a.size(), 32u);
    struct stat st
    {
    };
    ASSERT_EQ(::stat(path.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 077, 0u);
    EXPECT_EQ(loadOrCreateSecretFile(path, 32), a);
}

TEST(SecretFileTest, RejectsOpenPermissionsAndShortFiles)
{
    TempDir dir;
    const std::string loose = (dir.path / "loose.key").string();
    {
        std::ofstream(loose) << std::string(32, 'k');
    }
    ::chmod(loose.c_str(), 0644);
    EXPECT_THROW(loadOrCreateSecretFile(loose, 32), std::runtime_error);

    const std::string shortKey = (dir.path / "short.key").string();
    {
        std::ofstream(shortKey) << "abc";
    }
    ::chmod(shortKey.c_str(), 0600);
    EXPECT_THROW(loadOrCreateSecretFile(shortKey, 32), std::runtime_error);
}
