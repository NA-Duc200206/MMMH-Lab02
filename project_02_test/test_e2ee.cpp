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

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <string>
#include <vector>

namespace crypto = secnote::crypto;
using secnote::client::RemoteNoteService;
using secnote::http::HttpRequest;
using secnote::http::HttpRouter;
using secnote::http::HttpServer;
using secnote::server::NoteStore;
using secnote::server::ServerDb;
using secnote::server::ShareService;
using secnote::server::registerRoutes;

namespace {

std::vector<std::uint8_t> toBytes(const std::string& s) {
    return std::vector<std::uint8_t>(s.begin(), s.end());
}

std::vector<std::uint8_t> readAllBytes(const std::filesystem::path& path) {
    std::ifstream ifs(path, std::ios::binary);
    return std::vector<std::uint8_t>((std::istreambuf_iterator<char>(ifs)),
                                     std::istreambuf_iterator<char>());
}

void writeAllBytes(const std::filesystem::path& path, const std::vector<std::uint8_t>& data) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!data.empty()) {
        ofs.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }
}

bool containsSubsequence(const std::vector<std::uint8_t>& haystack, const std::string& needle) {
    if (needle.empty()) return false;
    return std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end()) !=
           haystack.end();
}

std::string extractShareId(const std::string& msg) {
    const std::string marker = "Share ID: ";
    const auto pos = msg.find(marker);
    if (pos == std::string::npos) return {};
    return msg.substr(pos + marker.size());
}

std::string extractNoteId(const std::string& msg) {
    const std::string marker = "ID: ";
    const auto pos = msg.find(marker);
    if (pos == std::string::npos) return {};
    return msg.substr(pos + marker.size());
}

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

struct TestEnv {
    TempDirGuard dir;
    PasswordHasher hasher;
    TokenService tokens;
    UserStore users;
    AuthService auth;
    std::mutex auth_mu;
    ServerDb db;
    NoteStore note_store;
    ShareService shares;
    HttpRouter router;

    explicit TestEnv(const std::string& name, const std::string& base_url = "http://127.0.0.1:8080")
        : dir(name),
          hasher("test-pepper-at-least-16-bytes!", PasswordHasher::Cost::Low),
          tokens("test-jwt-secret-must-be-at-least-32-bytes!!", 3600),
          users((dir.path / "test.db").string()),
          auth(users, hasher, tokens),
          db((dir.path / "test.db").string()),
          note_store((db.initializeSchema(), db), dir.path / "storage"),
          shares(db, note_store, base_url) {
        registerRoutes(router, auth, auth_mu, db, note_store, shares);
    }

    std::string registerAndLogin(const std::string& username, const std::string& password) {
        const auto reg = auth.registerUser(username, password);
        EXPECT_TRUE(reg.ok) << reg.message;
        const auto login = auth.login(username, password);
        EXPECT_TRUE(login.ok) << login.message;
        return login.token;
    }
};

}  // namespace

// Kiểm thử nguyên thủy trao đổi khóa X25519 + HKDF-SHA256 tạo khóa phiên và bọc/mở khóa ghi chú.
TEST(E2eeCryptoUnitTest, X25519KeyExchangeAndHkdfSessionKey) {
    const auto alice_eph = crypto::generateX25519KeyPair();
    const auto bob_id = crypto::generateX25519KeyPair();
    const auto eve_id = crypto::generateX25519KeyPair();

    ASSERT_EQ(alice_eph.public_key.size(), crypto::kX25519KeyBytes);
    ASSERT_EQ(bob_id.public_key.size(), crypto::kX25519KeyBytes);

    const auto shared_sender = crypto::x25519SharedSecret(alice_eph.private_key, bob_id.public_key);
    const auto shared_recipient =
        crypto::x25519SharedSecret(bob_id.private_key, alice_eph.public_key);
    ASSERT_TRUE(shared_sender.has_value());
    ASSERT_TRUE(shared_recipient.has_value());
    EXPECT_EQ(*shared_sender, *shared_recipient);

    const auto info = toBytes("secnote-e2ee-session-v1|alice|bob|note123");
    const auto sess_sender = crypto::hkdfSha256(*shared_sender, {}, info, crypto::kAes256KeyBytes);
    const auto sess_recipient =
        crypto::hkdfSha256(*shared_recipient, {}, info, crypto::kAes256KeyBytes);
    EXPECT_EQ(sess_sender, sess_recipient);

    const auto diff_info_sess =
        crypto::hkdfSha256(*shared_sender, {}, toBytes("secnote-e2ee-session-v1|alice|eve|note123"));
    EXPECT_NE(sess_sender, diff_info_sess);

    // Dùng session key bọc note_key, chỉ Bob mở được, Eve và dữ liệu bị sửa đều thất bại.
    const auto note_key = crypto::randomBytes(crypto::kAes256KeyBytes);
    auto wrapped = crypto::aes256GcmEncrypt(note_key, sess_sender);

    const auto unwrapped = crypto::aes256GcmDecrypt(wrapped, sess_recipient);
    ASSERT_TRUE(unwrapped.has_value());
    EXPECT_EQ(*unwrapped, note_key);

    const auto shared_eve = crypto::x25519SharedSecret(eve_id.private_key, alice_eph.public_key);
    ASSERT_TRUE(shared_eve.has_value());
    const auto sess_eve = crypto::hkdfSha256(*shared_eve, {}, info, crypto::kAes256KeyBytes);
    EXPECT_FALSE(crypto::aes256GcmDecrypt(wrapped, sess_eve).has_value());

    wrapped.ciphertext[0] ^= 0xFF;
    EXPECT_FALSE(crypto::aes256GcmDecrypt(wrapped, sess_recipient).has_value());
}

// Kiểm thử x25519SharedSecret từ chối khóa sai độ dài hoặc điểm bậc thấp toàn 0.
TEST(E2eeCryptoUnitTest, X25519RejectsInvalidOrLowOrderKeys) {
    const auto kp = crypto::generateX25519KeyPair();
    EXPECT_FALSE(crypto::x25519SharedSecret(kp.private_key, {1, 2, 3}).has_value());
    EXPECT_FALSE(crypto::x25519SharedSecret({1, 2, 3}, kp.public_key).has_value());

    const std::vector<std::uint8_t> all_zero_pub(crypto::kX25519KeyBytes, 0);
    EXPECT_FALSE(crypto::x25519SharedSecret(kp.private_key, all_zero_pub).has_value());
}

// Kiểm thử API HTTP /api/v1/e2ee/*: đăng ký khóa công khai, tạo/liệt kê/lấy/thu hồi chia sẻ và phân quyền.
TEST(E2eeRouterTest, PublicKeySharesAndAuthorization) {
    TestEnv env("secnote_e2ee_router");
    const std::string alice_token = env.registerAndLogin("alice_r", "StrongPass1");
    const std::string bob_token = env.registerAndLogin("bob_r", "StrongPass2");
    const std::string charlie_token = env.registerAndLogin("charlie_r", "StrongPass3");

    // Chưa đăng nhập -> 401
    HttpRequest unauth;
    unauth.method = "GET";
    unauth.path = "/api/v1/e2ee/shares";
    EXPECT_EQ(env.router.dispatch(unauth).status, 401);

    // Tạo note cho Alice
    const auto note_key = crypto::randomBytes(crypto::kAes256KeyBytes);
    const auto ct = crypto::aes256GcmEncrypt(toBytes("hello e2ee"), note_key);
    const auto meta = crypto::packAesGcm(crypto::aes256GcmEncrypt(toBytes("a.txt"), note_key));
    const std::string note_id = env.note_store.createNote(
        "alice_r",
        {meta, ct.ciphertext, ct.iv, ct.auth_tag, toBytes("wrap"),
         crypto::randomBytes(12), crypto::randomBytes(16)});

    // PUT public key sai kích thước -> 400
    HttpRequest bad_pub;
    bad_pub.method = "PUT";
    bad_pub.path = "/api/v1/e2ee/public-key";
    bad_pub.headers["Authorization"] = "Bearer " + bob_token;
    bad_pub.body = nlohmann::json{{"public_key_b64", crypto::toBase64({1, 2, 3})}}.dump();
    EXPECT_EQ(env.router.dispatch(bad_pub).status, 400);

    // Bob đăng ký public key hợp lệ -> 200
    const auto bob_kp = crypto::generateX25519KeyPair();
    HttpRequest put_pub;
    put_pub.method = "PUT";
    put_pub.path = "/api/v1/e2ee/public-key";
    put_pub.headers["Authorization"] = "Bearer " + bob_token;
    put_pub.body = nlohmann::json{{"public_key_b64", crypto::toBase64(bob_kp.public_key)}}.dump();
    EXPECT_EQ(env.router.dispatch(put_pub).status, 200);

    // Alice lấy public key của Bob -> 200
    HttpRequest get_pub;
    get_pub.method = "GET";
    get_pub.path = "/api/v1/e2ee/public-key/bob_r";
    get_pub.headers["Authorization"] = "Bearer " + alice_token;
    const auto get_pub_resp = env.router.dispatch(get_pub);
    ASSERT_EQ(get_pub_resp.status, 200);
    EXPECT_EQ(nlohmann::json::parse(get_pub_resp.body).at("public_key_b64").get<std::string>(),
              crypto::toBase64(bob_kp.public_key));

    // Tạo share cho Charlie (chưa có public key) -> 404
    const auto eph = crypto::generateX25519KeyPair();
    HttpRequest no_key_share;
    no_key_share.method = "POST";
    no_key_share.path = "/api/v1/e2ee/shares";
    no_key_share.headers["Authorization"] = "Bearer " + alice_token;
    no_key_share.body = nlohmann::json{
        {"note_id", note_id},
        {"recipient_username", "charlie_r"},
        {"ephemeral_pub_b64", crypto::toBase64(eph.public_key)},
        {"wrapped_key_b64", crypto::toBase64(toBytes("wk"))},
        {"wrap_iv_b64", crypto::toBase64(crypto::randomBytes(12))},
        {"wrap_tag_b64", crypto::toBase64(crypto::randomBytes(16))},
    }
                            .dump();
    EXPECT_EQ(env.router.dispatch(no_key_share).status, 404);

    // Tạo share cho Bob -> 201
    HttpRequest create_share = no_key_share;
    create_share.body = nlohmann::json{
        {"note_id", note_id},
        {"recipient_username", "bob_r"},
        {"ephemeral_pub_b64", crypto::toBase64(eph.public_key)},
        {"wrapped_key_b64", crypto::toBase64(toBytes("wk"))},
        {"wrap_iv_b64", crypto::toBase64(crypto::randomBytes(12))},
        {"wrap_tag_b64", crypto::toBase64(crypto::randomBytes(16))},
    }
                            .dump();
    const auto create_resp = env.router.dispatch(create_share);
    ASSERT_EQ(create_resp.status, 201);
    const std::string share_id =
        nlohmann::json::parse(create_resp.body).at("e2ee_share_id").get<std::string>();

    // Bob list thấy share, Charlie không xem được chi tiết -> 404
    HttpRequest bob_list;
    bob_list.method = "GET";
    bob_list.path = "/api/v1/e2ee/shares";
    bob_list.headers["Authorization"] = "Bearer " + bob_token;
    const auto bob_list_resp = env.router.dispatch(bob_list);
    ASSERT_EQ(bob_list_resp.status, 200);
    EXPECT_EQ(nlohmann::json::parse(bob_list_resp.body).at("shares").size(), 1u);

    HttpRequest charlie_get;
    charlie_get.method = "GET";
    charlie_get.path = "/api/v1/e2ee/shares/" + share_id;
    charlie_get.headers["Authorization"] = "Bearer " + charlie_token;
    EXPECT_EQ(env.router.dispatch(charlie_get).status, 404);

    // Bob không thu hồi được share của Alice -> 404; Alice thu hồi -> 200, sau đó Bob đọc -> 410
    HttpRequest bob_del;
    bob_del.method = "DELETE";
    bob_del.path = "/api/v1/e2ee/shares/" + share_id;
    bob_del.headers["Authorization"] = "Bearer " + bob_token;
    EXPECT_EQ(env.router.dispatch(bob_del).status, 404);

    HttpRequest alice_del = bob_del;
    alice_del.headers["Authorization"] = "Bearer " + alice_token;
    EXPECT_EQ(env.router.dispatch(alice_del).status, 200);

    HttpRequest bob_get = charlie_get;
    bob_get.headers["Authorization"] = "Bearer " + bob_token;
    EXPECT_EQ(env.router.dispatch(bob_get).status, 410);
}

// Kiểm thử luồng E2EE end-to-end qua HttpServer thật: shareToUser -> receive -> Zero-Knowledge -> thu hồi.
TEST(E2eeEndToEndTest, LiveHttpShareToUserReceiveAndRevoke) {
    constexpr std::uint16_t kPort = 18090;
    const std::string base_url = "http://127.0.0.1:" + std::to_string(kPort);
    TestEnv env("secnote_e2ee_e2e", base_url);

    HttpServer server("127.0.0.1", kPort, env.router);
    ASSERT_TRUE(server.start());

    const auto src_file = env.dir.path / "secret_e2ee.txt";
    const auto out_bob = env.dir.path / "out" / "bob_received.txt";
    const auto out_charlie = env.dir.path / "out" / "charlie_received.txt";
    const std::string secret_text = "Ghi chú E2EE trao đổi khóa X25519 + khóa phiên HKDF!";
    writeAllBytes(src_file, toBytes(secret_text));

    RemoteNoteService alice(base_url, /*low_cost_kdf=*/true);
    RemoteNoteService bob(base_url, /*low_cost_kdf=*/true);
    RemoteNoteService charlie(base_url, /*low_cost_kdf=*/true);

    ASSERT_TRUE(alice.registerUser("alice_e2ee", "StrongPassword1").ok);
    ASSERT_TRUE(alice.login("alice_e2ee", "StrongPassword1").ok);

    ASSERT_TRUE(bob.registerUser("bob_e2ee", "StrongPassword2").ok);
    ASSERT_TRUE(bob.login("bob_e2ee", "StrongPassword2").ok);

    ASSERT_TRUE(charlie.registerUser("charlie_e2ee", "StrongPassword3").ok);
    ASSERT_TRUE(charlie.login("charlie_e2ee", "StrongPassword3").ok);

    const auto up = alice.upload(src_file.string());
    ASSERT_TRUE(up.ok) << up.message;
    const std::string note_id = extractNoteId(up.message);
    ASSERT_FALSE(note_id.empty());

    const auto share_res = alice.shareToUser(note_id, "bob_e2ee");
    ASSERT_TRUE(share_res.ok) << share_res.message;
    const std::string share_id = extractShareId(share_res.message);
    ASSERT_FALSE(share_id.empty());

    // Zero-Knowledge: plaintext không xuất hiện trong DB hoặc file ciphertext trên đĩa.
    const auto disk_bytes = readAllBytes(env.dir.path / "storage" / (note_id + ".bin"));
    EXPECT_FALSE(containsSubsequence(disk_bytes, secret_text));
    const auto db_bytes = readAllBytes(env.dir.path / "test.db");
    EXPECT_FALSE(containsSubsequence(db_bytes, secret_text));

    // Bob nhận và giải mã thành công nội dung giống hệt bản gốc.
    const auto recv_bob = bob.receive(share_id, out_bob.string());
    ASSERT_TRUE(recv_bob.ok) << recv_bob.message;
    EXPECT_EQ(readAllBytes(out_bob), toBytes(secret_text));

    // Charlie (người thứ 3) không thể nhận chia sẻ của Bob.
    EXPECT_FALSE(charlie.receive(share_id, out_charlie.string()).ok);
    EXPECT_FALSE(std::filesystem::exists(out_charlie));

    // Alice thu hồi chia sẻ -> Bob không thể nhận lại được nữa.
    ASSERT_TRUE(alice.revokeE2eeShare(share_id).ok);
    EXPECT_FALSE(bob.receive(share_id, (env.dir.path / "out" / "after_revoke.txt").string()).ok);

    server.stop();
}
