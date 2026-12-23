#include "auth_service.h"
#include "client/remote_note_service.h"
#include "common/crypto_utils.h"
#include "server/http_server.h"
#include "server/note_store.h"
#include "server/routes.h"
#include "server/server_db.h"
#include "server/share_service.h"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace crypto = secnote::crypto;
namespace srv = secnote::server;
using secnote::client::RemoteNoteService;
using secnote::http::HttpRouter;
using secnote::http::HttpServer;

namespace {

// Chuyển chuỗi UTF-8 sang vector byte.
std::vector<std::uint8_t> toBytes(const std::string& s) {
    return std::vector<std::uint8_t>(s.begin(), s.end());
}

// Đọc toàn bộ nội dung nhị phân của file tại `path`.
std::vector<std::uint8_t> readAllBytes(const std::filesystem::path& path) {
    std::ifstream ifs(path, std::ios::binary);
    return std::vector<std::uint8_t>((std::istreambuf_iterator<char>(ifs)),
                                     std::istreambuf_iterator<char>());
}

// Ghi đè toàn bộ mảng byte ra file tại `path` (tự tạo thư mục cha).
void writeAllBytes(const std::filesystem::path& path, const std::vector<std::uint8_t>& data) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!data.empty()) {
        ofs.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }
}

// Guard RAII tạo thư mục tạm riêng cho mỗi test và tự động xóa sạch khi kết thúc test.
struct TempDirGuard {
    std::filesystem::path path;
    explicit TempDirGuard(const std::string& name)
        : path(std::filesystem::temp_directory_path() / name) {
        std::filesystem::remove_all(path);
        std::filesystem::create_directories(path);
    }
    ~TempDirGuard() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

// Môi trường test tích hợp cho ShareService gồm DB tạm, kho file mã hóa, AuthService, NoteStore và HttpRouter.
struct ShareTestEnv {
    TempDirGuard dir;
    PasswordHasher hasher;
    TokenService tokens;
    UserStore users;
    AuthService auth;
    std::mutex auth_mu;
    srv::ServerDb db;
    srv::NoteStore note_store;
    srv::ShareService shares;
    HttpRouter router;

    explicit ShareTestEnv(const std::string& name,
                          const std::string& base_url = "http://127.0.0.1:8080")
        : dir(name),
          hasher("test-pepper-at-least-16-bytes!", PasswordHasher::Cost::Low),
          tokens("test-jwt-secret-must-be-at-least-32-bytes!!", 3600),
          users((dir.path / "test.db").string()),
          auth(users, hasher, tokens),
          db((dir.path / "test.db").string()),
          note_store((db.initializeSchema(), db), dir.path / "storage"),
          shares(db, note_store, base_url) {
        srv::registerRoutes(router, auth, auth_mu, db, note_store, shares);
    }

    std::string createDummyNote(const std::string& owner,
                                const std::string& plaintext = "hello secret") {
        const auto note_key = crypto::randomBytes(crypto::kAes256KeyBytes);
        const auto master_key = crypto::randomBytes(crypto::kAes256KeyBytes);
        const auto ct = crypto::aes256GcmEncrypt(toBytes(plaintext), note_key);
        const auto meta = crypto::packAesGcm(crypto::aes256GcmEncrypt(toBytes("note.txt"), note_key));
        const auto wrap = crypto::aes256GcmEncrypt(note_key, master_key);
        srv::CreateNoteInput input{meta, ct.ciphertext, ct.iv, ct.auth_tag,
                                   wrap.ciphertext, wrap.iv, wrap.auth_tag};
        return note_store.createNote(owner, input);
    }
};

// Tách phần giá trị đứng sau tiền tố `prefix` trong thông điệp trả về.
std::string extractValueAfterPrefix(const std::string& message, const std::string& prefix) {
    const auto pos = message.find(prefix);
    if (pos == std::string::npos) return {};
    return message.substr(pos + prefix.size());
}

// Tạo đối tượng Session giả phục vụ unit test kiểm tra `require_auth`.
Session makeSession(const std::string& username) {
    Session s;
    s.username = username;
    s.tokenId = "test-jti";
    return s;
}

}  // namespace

// Kiểm tra ghép URL, gắn/cắt fragment #k=, parse URL hợp lệ và từ chối URL sai định dạng.
TEST(ShareUrlTest, BuildAppendStripAndParseValidAndMalformedUrls) {
    const std::string base = srv::buildShareUrlBase("http://127.0.0.1:8080/", "abcDEF_123-xyz", 1790000123);
    EXPECT_EQ(base, "http://127.0.0.1:8080/api/v1/shares/abcDEF_123-xyz?exp=1790000123");

    const std::string key_b64u = crypto::toBase64Url(crypto::randomBytes(32));
    const std::string full = srv::appendKeyFragment(base, key_b64u);
    EXPECT_EQ(srv::stripFragment(full), base);

    const auto parsed = srv::parseShareUrl(full);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->scheme, "http");
    EXPECT_EQ(parsed->host, "127.0.0.1");
    EXPECT_EQ(parsed->port, 8080u);
    EXPECT_EQ(parsed->share_id, "abcDEF_123-xyz");
    EXPECT_EQ(parsed->expires_at, 1790000123);
    ASSERT_TRUE(parsed->key_b64url.has_value());
    EXPECT_EQ(*parsed->key_b64url, key_b64u);

    const auto parsed_no_frag = srv::parseShareUrl("https://example.com/api/v1/shares/id1?exp=500");
    ASSERT_TRUE(parsed_no_frag.has_value());
    EXPECT_EQ(parsed_no_frag->port, 0u);
    EXPECT_FALSE(parsed_no_frag->key_b64url.has_value());

    // Malformed cases
    EXPECT_FALSE(srv::parseShareUrl("").has_value());
    EXPECT_FALSE(srv::parseShareUrl("ftp://host/api/v1/shares/id1?exp=10").has_value());
    EXPECT_FALSE(srv::parseShareUrl("http://host:99999/api/v1/shares/id1?exp=10").has_value());
    EXPECT_FALSE(srv::parseShareUrl("http://host/api/v1/other/id1?exp=10").has_value());
    EXPECT_FALSE(srv::parseShareUrl("http://host/api/v1/shares/id1").has_value());
    EXPECT_FALSE(srv::parseShareUrl("http://host/api/v1/shares/id1?exp=0").has_value());
    EXPECT_FALSE(srv::parseShareUrl("http://host/api/v1/shares/id1?exp=-5").has_value());
    EXPECT_FALSE(srv::parseShareUrl("http://host/api/v1/shares/id1?exp=10#bad=xyz").has_value());
    EXPECT_FALSE(srv::parseShareUrl("http://host/api/v1/shares/id1?exp=10#k=bad+key/").has_value());
}

// Kiểm tra ràng buộc đầu vào khi tạo share link (TTL, max_views, 404/403) và độ dài/tính duy nhất của share_id 128-bit.
TEST(ShareServiceTest, CreateValidationAndUnique128BitIds) {
    ShareTestEnv env("secnote_share_create_val");
    const std::string note_id = env.createDummyNote("alice");

    EXPECT_EQ(env.shares.createShare("alice", {note_id, 0, 1, false}).error,
              srv::ShareError::InvalidInput);
    EXPECT_EQ(env.shares.createShare("alice", {note_id, srv::ShareService::kMaxTtlSeconds + 1, 1, false}).error,
              srv::ShareError::InvalidInput);
    EXPECT_EQ(env.shares.createShare("alice", {note_id, 60, -1, false}).error,
              srv::ShareError::InvalidInput);
    EXPECT_EQ(env.shares.createShare("alice", {"missingNoteId", 60, 1, false}).error,
              srv::ShareError::NotFound);
    EXPECT_EQ(env.shares.createShare("bob", {note_id, 60, 1, false}).error,
              srv::ShareError::Forbidden);

    std::set<std::string> ids;
    for (int i = 0; i < 10; ++i) {
        const auto res = env.shares.createShare("alice", {note_id, 60, 0, false}, 1000);
        ASSERT_TRUE(res.ok()) << res.message;
        EXPECT_EQ(res.value->share_id.size(), 22u);  // 128-bit Base64URL without padding
        ids.insert(res.value->share_id);
    }
    EXPECT_EQ(ids.size(), 10u);
}

// Kiểm tra lazy expiration: hết hạn TTL sẽ đánh dấu EXPIRED trong DB và trả lỗi GoneExpired (410).
TEST(ShareServiceTest, TtlExpiryMarksRowExpiredAndReturnsGone) {
    ShareTestEnv env("secnote_share_ttl");
    const std::string note_id = env.createDummyNote("alice");
    const auto created = env.shares.createShare("alice", {note_id, 60, 0, false}, 1000);
    ASSERT_TRUE(created.ok());

    const auto ok_before = env.shares.accessShare(created.value->share_id, std::nullopt, 1059);
    ASSERT_TRUE(ok_before.ok());

    const auto expired = env.shares.accessShare(created.value->share_id, std::nullopt, 1060);
    EXPECT_EQ(expired.error, srv::ShareError::GoneExpired);

    const auto list = env.shares.listShares("alice");
    ASSERT_TRUE(list.ok());
    ASSERT_EQ(list.value->size(), 1u);
    EXPECT_EQ(list.value->at(0).status, srv::ShareStatus::Expired);
}

// Kiểm tra giới hạn lượt xem max_views = 1, max_views = 3 và chế độ không giới hạn (0).
TEST(ShareServiceTest, ViewLimitsAndUnlimitedMode) {
    ShareTestEnv env("secnote_share_views");
    const std::string note_id = env.createDummyNote("alice");

    const auto s1 = env.shares.createShare("alice", {note_id, 300, 1, false}, 1000);
    ASSERT_TRUE(s1.ok());
    const auto a1 = env.shares.accessShare(s1.value->share_id, std::nullopt, 1001);
    ASSERT_TRUE(a1.ok());
    ASSERT_TRUE(a1.value->remaining_views.has_value());
    EXPECT_EQ(*a1.value->remaining_views, 0);
    EXPECT_EQ(env.shares.accessShare(s1.value->share_id, std::nullopt, 1002).error,
              srv::ShareError::GoneExhausted);

    const auto s3 = env.shares.createShare("alice", {note_id, 300, 3, false}, 1000);
    ASSERT_TRUE(s3.ok());
    EXPECT_EQ(*env.shares.accessShare(s3.value->share_id, std::nullopt, 1001).value->remaining_views, 2);
    EXPECT_EQ(*env.shares.accessShare(s3.value->share_id, std::nullopt, 1002).value->remaining_views, 1);
    EXPECT_EQ(*env.shares.accessShare(s3.value->share_id, std::nullopt, 1003).value->remaining_views, 0);
    EXPECT_EQ(env.shares.accessShare(s3.value->share_id, std::nullopt, 1004).error,
              srv::ShareError::GoneExhausted);

    const auto su = env.shares.createShare("alice", {note_id, 300, 0, false}, 1000);
    ASSERT_TRUE(su.ok());
    for (int i = 0; i < 5; ++i) {
        const auto au = env.shares.accessShare(su.value->share_id, std::nullopt, 1001 + i);
        ASSERT_TRUE(au.ok());
        EXPECT_FALSE(au.value->remaining_views.has_value());
    }
}

// Kiểm tra race condition: 10 luồng truy cập đồng thời link max_views = 1 chỉ đúng 1 luồng thành công.
TEST(ShareServiceTest, ConcurrentAccessRespectsMaxViewsAtomically) {
    ShareTestEnv env("secnote_share_race");
    const std::string note_id = env.createDummyNote("alice");
    const auto created = env.shares.createShare("alice", {note_id, 300, 1, false}, 1000);
    ASSERT_TRUE(created.ok());

    std::atomic<int> successes{0};
    std::atomic<int> exhausted{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 10; ++i) {
        threads.emplace_back([&]() {
            const auto res = env.shares.accessShare(created.value->share_id, std::nullopt, 1001);
            if (res.ok()) {
                successes.fetch_add(1);
            } else if (res.error == srv::ShareError::GoneExhausted) {
                exhausted.fetch_add(1);
            }
        });
    }
    for (auto& t : threads) t.join();

    EXPECT_EQ(successes.load(), 1);
    EXPECT_EQ(exhausted.load(), 9);
}

// Kiểm tra require_auth (401 không trừ lượt), thu hồi theo share_id/note_id (403 nếu không phải chủ) và cleanupExpired.
TEST(ShareServiceTest, RequireAuthRevokeAndCleanupExpired) {
    ShareTestEnv env("secnote_share_auth_revoke");
    const std::string note_id = env.createDummyNote("alice");

    // require_auth: unauthenticated gets 401 without consuming a view
    const auto s_auth = env.shares.createShare("alice", {note_id, 300, 1, true}, 1000);
    ASSERT_TRUE(s_auth.ok());
    EXPECT_EQ(env.shares.accessShare(s_auth.value->share_id, std::nullopt, 1001).error,
              srv::ShareError::Unauthorized);
    const auto ok_auth = env.shares.accessShare(s_auth.value->share_id, makeSession("bob"), 1002);
    ASSERT_TRUE(ok_auth.ok());
    EXPECT_EQ(*ok_auth.value->remaining_views, 0);

    // Revoke by share_id (non-owner -> 403)
    const auto s_rev1 = env.shares.createShare("alice", {note_id, 300, 5, false}, 1000);
    ASSERT_TRUE(s_rev1.ok());
    EXPECT_EQ(env.shares.revokeShare("bob", s_rev1.value->share_id, 1005).error,
              srv::ShareError::Forbidden);
    ASSERT_TRUE(env.shares.revokeShare("alice", s_rev1.value->share_id, 1006).ok());
    EXPECT_EQ(env.shares.accessShare(s_rev1.value->share_id, std::nullopt, 1007).error,
              srv::ShareError::GoneRevoked);

    // Revoke by note_id (revokes all ACTIVE links for that note)
    const auto s_rev2 = env.shares.createShare("alice", {note_id, 300, 5, false}, 1000);
    ASSERT_TRUE(s_rev2.ok());
    ASSERT_TRUE(env.shares.revokeShare("alice", note_id, 1008).ok());
    EXPECT_EQ(env.shares.accessShare(s_rev2.value->share_id, std::nullopt, 1009).error,
              srv::ShareError::GoneRevoked);

    // Active link kept, exhausted & revoked links removed by cleanupExpired
    const auto s_active = env.shares.createShare("alice", {note_id, 600, 5, false}, 1000);
    ASSERT_TRUE(s_active.ok());
    const std::size_t removed = env.shares.cleanupExpired(1010);
    EXPECT_EQ(removed, 3u);

    const auto remaining = env.shares.listShares("alice");
    ASSERT_TRUE(remaining.ok());
    ASSERT_EQ(remaining.value->size(), 1u);
    EXPECT_EQ(remaining.value->at(0).share_id, s_active.value->share_id);
}

// Kiểm tra luồng HTTP thật end-to-end: chia sẻ Zero-Knowledge, mở link khách, sửa khóa #k=, require_auth và thu hồi.
TEST(ShareEndToEndTest, ZeroKnowledgeHttpShareOpenRequireAuthRevokeAndTamperedKey) {
    constexpr std::uint16_t kPort = 18089;
    const std::string base_url = "http://127.0.0.1:" + std::to_string(kPort);
    ShareTestEnv env("secnote_share_e2e", base_url);

    HttpServer server("127.0.0.1", kPort, env.router);
    ASSERT_TRUE(server.start());

    const auto src_file = env.dir.path / "secret_doc.txt";
    const auto guest_out = env.dir.path / "guest_out.txt";
    const auto bob_out = env.dir.path / "bob_out.txt";
    const auto secret_bytes = toBytes("Bí mật chia sẻ Zero-Knowledge qua URL tạm thời!");
    writeAllBytes(src_file, secret_bytes);

    RemoteNoteService alice(base_url, /*low_cost_kdf=*/true);
    ASSERT_TRUE(alice.registerUser("alice_share", "StrongPassword9").ok);
    ASSERT_TRUE(alice.login("alice_share", "StrongPassword9").ok);
    const auto up = alice.upload(src_file.string());
    ASSERT_TRUE(up.ok) << up.message;
    const std::string note_id = extractValueAfterPrefix(up.message, "ID: ");

    // 1. Public link with max_views = 1
    const auto sh = alice.share(note_id, 5, 1);
    ASSERT_TRUE(sh.ok) << sh.message;
    const std::string share_url = extractValueAfterPrefix(sh.message, "URL chia sẻ: ");
    ASSERT_NE(share_url.find("#k="), std::string::npos);

    // Tampered #k= must fail GCM authentication? First check on a multi-view link so view isn't burned.
    const auto sh_multi = alice.shareWithTtlSeconds(note_id, 120, 3, false);
    ASSERT_TRUE(sh_multi.ok) << sh_multi.message;
    std::string tampered_url = extractValueAfterPrefix(sh_multi.message, "URL chia sẻ: ");
    tampered_url.back() = (tampered_url.back() == 'A') ? 'B' : 'A';
    RemoteNoteService guest(base_url, /*low_cost_kdf=*/true);
    EXPECT_FALSE(guest.openUrl(tampered_url, guest_out.string()).ok);

    // Valid guest open succeeds and decrypts byte-for-byte
    const auto opened = guest.openUrl(share_url, guest_out.string());
    ASSERT_TRUE(opened.ok) << opened.message;
    EXPECT_EQ(readAllBytes(guest_out), secret_bytes);

    // Second open hits 410 Exhausted
    EXPECT_FALSE(guest.openUrl(share_url, guest_out.string()).ok);

    // 2. require_auth link
    const auto sh_auth = alice.shareWithTtlSeconds(note_id, 120, 2, true);
    ASSERT_TRUE(sh_auth.ok) << sh_auth.message;
    const std::string auth_url = extractValueAfterPrefix(sh_auth.message, "URL chia sẻ: ");
    EXPECT_FALSE(guest.openUrl(auth_url, bob_out.string()).ok);

    RemoteNoteService bob(base_url, /*low_cost_kdf=*/true);
    ASSERT_TRUE(bob.registerUser("bob_share", "StrongPassword9").ok);
    ASSERT_TRUE(bob.login("bob_share", "StrongPassword9").ok);
    const auto bob_opened = bob.openUrl(auth_url, bob_out.string());
    ASSERT_TRUE(bob_opened.ok) << bob_opened.message;
    EXPECT_EQ(readAllBytes(bob_out), secret_bytes);

    // 3. Revoke by share_id
    const auto auth_parts = srv::parseShareUrl(auth_url);
    ASSERT_TRUE(auth_parts.has_value());
    EXPECT_FALSE(bob.revoke(auth_parts->share_id).ok);  // non-owner
    ASSERT_TRUE(alice.revoke(auth_parts->share_id).ok);
    EXPECT_FALSE(bob.openUrl(auth_url, bob_out.string()).ok);

    server.stop();
}
