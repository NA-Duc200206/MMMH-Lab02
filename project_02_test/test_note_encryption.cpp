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
#include <sqlite3.h>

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

// Kiểm tra chuỗi plaintext `needle` có xuất hiện nguyên vẹn trong mảng byte `haystack` hay không.
bool containsSubsequence(const std::vector<std::uint8_t>& haystack, const std::string& needle) {
    if (needle.empty()) return false;
    return std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end()) !=
           haystack.end();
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

// Môi trường test tích hợp gồm DB tạm, kho file mã hóa, AuthService, NoteStore, ShareService và HttpRouter.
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
        HttpRequest reg;
        reg.method = "POST";
        reg.path = "/api/v1/auth/register";
        reg.body = nlohmann::json{{"username", username}, {"password", password}}.dump();
        EXPECT_EQ(router.dispatch(reg).status, 201);

        HttpRequest login;
        login.method = "POST";
        login.path = "/api/v1/auth/login";
        login.body = nlohmann::json{{"username", username}, {"password", password}}.dump();
        const auto resp = router.dispatch(login);
        EXPECT_EQ(resp.status, 200);
        return nlohmann::json::parse(resp.body).at("token").get<std::string>();
    }
};

// Tách note_id đứng sau khoảng trắng cuối cùng trong thông điệp upload.
std::string extractIdAfterColon(const std::string& message) {
    const auto pos = message.rfind(' ');
    if (pos == std::string::npos) return {};
    return message.substr(pos + 1);
}

}  // namespace

// Kiểm tra encode/decode Base64 và Base64URL khứ hồi, đồng thời từ chối chuỗi sai định dạng.
TEST(CryptoUtilsTest, Base64AndBase64UrlRoundTripAndRejectInvalid) {
    const std::vector<std::uint8_t> raw = {0x00, 0xfb, 0xff, 0x3e, 0x3f, 0x80, 0x41};
    const std::string b64 = crypto::toBase64(raw);
    const std::string b64u = crypto::toBase64Url(raw);

    EXPECT_EQ(b64u.find('+'), std::string::npos);
    EXPECT_EQ(b64u.find('/'), std::string::npos);
    EXPECT_EQ(b64u.find('='), std::string::npos);

    EXPECT_EQ(crypto::fromBase64(b64), raw);
    EXPECT_EQ(crypto::fromBase64Url(b64u), raw);
    EXPECT_EQ(crypto::fromBase64(""), std::vector<std::uint8_t>{});
    EXPECT_EQ(crypto::fromBase64Url(""), std::vector<std::uint8_t>{});

    EXPECT_FALSE(crypto::fromBase64("not!valid@base64").has_value());
    EXPECT_FALSE(crypto::fromBase64Url("abc+def/").has_value());
    EXPECT_FALSE(crypto::fromBase64Url("valid$$$").has_value());
}

// Kiểm tra dẫn xuất Master Key bằng Argon2id có tính tất định và nhạy với mật khẩu/salt.
TEST(CryptoUtilsTest, DeriveMasterKeyDeterministicAndSensitive) {
    const auto salt1 = crypto::randomBytes(crypto::kKdfSaltBytes);
    const auto salt2 = crypto::randomBytes(crypto::kKdfSaltBytes);

    const auto k1 = crypto::deriveMasterKey("SecretPass123!", salt1, true);
    const auto k1_again = crypto::deriveMasterKey("SecretPass123!", salt1, true);
    const auto k_diff_pass = crypto::deriveMasterKey("SecretPass124!", salt1, true);
    const auto k_diff_salt = crypto::deriveMasterKey("SecretPass123!", salt2, true);

    EXPECT_EQ(k1.size(), crypto::kAes256KeyBytes);
    EXPECT_EQ(k1, k1_again);
    EXPECT_NE(k1, k_diff_pass);
    EXPECT_NE(k1, k_diff_salt);
    EXPECT_THROW(crypto::deriveMasterKey("pass", {1, 2, 3}, true), std::invalid_argument);
}

// Kiểm tra mã hóa/giải mã AES-256-GCM với dữ liệu rỗng, UTF-8 tiếng Việt, nhị phân 64KB và pack/unpack.
TEST(CryptoUtilsTest, Aes256GcmRoundTripEmptyUtf8AndBinary) {
    const auto key = crypto::randomBytes(crypto::kAes256KeyBytes);
    const auto aad = toBytes("note-meta-v1");

    const std::vector<std::uint8_t> empty_data;
    const auto enc_empty = crypto::aes256GcmEncrypt(empty_data, key, aad);
    EXPECT_EQ(enc_empty.iv.size(), crypto::kGcmIvBytes);
    EXPECT_EQ(enc_empty.auth_tag.size(), crypto::kGcmTagBytes);
    EXPECT_EQ(crypto::aes256GcmDecrypt(enc_empty, key, aad), empty_data);

    const auto utf8_data = toBytes("Ghi chú bí mật tiếng Việt: こんにちは 🔐");
    const auto enc_utf8 = crypto::aes256GcmEncrypt(utf8_data, key);
    EXPECT_NE(enc_utf8.ciphertext, utf8_data);
    EXPECT_EQ(crypto::aes256GcmDecrypt(enc_utf8, key), utf8_data);

    const auto binary_data = crypto::randomBytes(65536);
    const auto enc_bin = crypto::aes256GcmEncrypt(binary_data, key, aad);
    const auto packed = crypto::packAesGcm(enc_bin);
    const auto unpacked = crypto::unpackAesGcm(packed);
    ASSERT_TRUE(unpacked.has_value());
    EXPECT_EQ(crypto::aes256GcmDecrypt(*unpacked, key, aad), binary_data);

    EXPECT_FALSE(crypto::unpackAesGcm({1, 2, 3}).has_value());
}

// Kiểm tra AES-256-GCM từ chối khi sửa 1 bit ở ciphertext, IV, tag, AAD hoặc dùng sai khóa.
TEST(CryptoUtilsTest, Aes256GcmRejectsAnyTampering) {
    const auto key = crypto::randomBytes(crypto::kAes256KeyBytes);
    const auto wrong_key = crypto::randomBytes(crypto::kAes256KeyBytes);
    const auto aad = toBytes("aad");
    const auto enc = crypto::aes256GcmEncrypt(toBytes("Top secret payload"), key, aad);

    auto bad_ct = enc;
    bad_ct.ciphertext[0] ^= 0x01;
    EXPECT_FALSE(crypto::aes256GcmDecrypt(bad_ct, key, aad).has_value());

    auto bad_iv = enc;
    bad_iv.iv[0] ^= 0x01;
    EXPECT_FALSE(crypto::aes256GcmDecrypt(bad_iv, key, aad).has_value());

    auto bad_tag = enc;
    bad_tag.auth_tag[0] ^= 0x01;
    EXPECT_FALSE(crypto::aes256GcmDecrypt(bad_tag, key, aad).has_value());

    EXPECT_FALSE(crypto::aes256GcmDecrypt(enc, key, toBytes("bad")).has_value());
    EXPECT_FALSE(crypto::aes256GcmDecrypt(enc, wrong_key, aad).has_value());
}

// Kiểm tra API /api/v1/notes bắt buộc xác thực, lưu Zero-Knowledge trên đĩa/DB và cô lập giữa 2 người dùng.
TEST(NotesApiTest, RequiresAuthAndIsolatesCrossUserAccess) {
    TestEnv env("secnote_notes_api_isolation");
    const std::string alice_token = env.registerAndLogin("alice_01", "StrongPass9");
    const std::string bob_token = env.registerAndLogin("bob_02", "StrongPass9");

    // Unauthenticated requests get 401
    HttpRequest no_auth;
    no_auth.method = "GET";
    no_auth.path = "/api/v1/notes";
    EXPECT_EQ(env.router.dispatch(no_auth).status, 401);

    // Invalid body gets 400
    HttpRequest bad_post;
    bad_post.method = "POST";
    bad_post.path = "/api/v1/notes";
    bad_post.headers["Authorization"] = "Bearer " + alice_token;
    bad_post.body = R"({"encrypted_meta_b64":"AA==","ciphertext_b64":"AA==","iv_b64":"AA=="})";
    EXPECT_EQ(env.router.dispatch(bad_post).status, 400);

    // Valid encrypted upload by Alice
    const auto master_key = crypto::randomBytes(crypto::kAes256KeyBytes);
    const auto note_key = crypto::randomBytes(crypto::kAes256KeyBytes);
    const std::string secret_text = "SUPER_SECRET_PLAINTEXT_MARKER_999";
    const auto ct = crypto::aes256GcmEncrypt(toBytes(secret_text), note_key);
    const auto meta = crypto::packAesGcm(crypto::aes256GcmEncrypt(toBytes("secret.txt"), note_key));
    const auto wrap = crypto::aes256GcmEncrypt(note_key, master_key);

    HttpRequest create;
    create.method = "POST";
    create.path = "/api/v1/notes";
    create.headers["Authorization"] = "Bearer " + alice_token;
    create.body = nlohmann::json{
        {"encrypted_meta_b64", crypto::toBase64(meta)},
        {"ciphertext_b64", crypto::toBase64(ct.ciphertext)},
        {"iv_b64", crypto::toBase64(ct.iv)},
        {"auth_tag_b64", crypto::toBase64(ct.auth_tag)},
        {"wrapped_key_b64", crypto::toBase64(wrap.ciphertext)},
        {"key_wrap_iv_b64", crypto::toBase64(wrap.iv)},
        {"key_wrap_tag_b64", crypto::toBase64(wrap.auth_tag)},
    }
                      .dump();
    const auto create_resp = env.router.dispatch(create);
    ASSERT_EQ(create_resp.status, 201);
    const std::string note_id =
        nlohmann::json::parse(create_resp.body).at("note_id").get<std::string>();

    // Zero-Knowledge check: plaintext must NOT exist on disk or in DB
    const auto disk_bytes = readAllBytes(env.dir.path / "storage" / (note_id + ".bin"));
    EXPECT_FALSE(containsSubsequence(disk_bytes, secret_text));
    EXPECT_FALSE(containsSubsequence(disk_bytes, "secret.txt"));

    const auto db_bytes = readAllBytes(env.dir.path / "test.db");
    EXPECT_FALSE(containsSubsequence(db_bytes, secret_text));
    EXPECT_FALSE(containsSubsequence(db_bytes, "secret.txt"));

    // Bob cannot see, read, or delete Alice's note
    HttpRequest bob_list;
    bob_list.method = "GET";
    bob_list.path = "/api/v1/notes";
    bob_list.headers["Authorization"] = "Bearer " + bob_token;
    const auto bob_list_resp = env.router.dispatch(bob_list);
    ASSERT_EQ(bob_list_resp.status, 200);
    EXPECT_TRUE(nlohmann::json::parse(bob_list_resp.body).at("notes").empty());

    HttpRequest bob_get;
    bob_get.method = "GET";
    bob_get.path = "/api/v1/notes/" + note_id;
    bob_get.headers["Authorization"] = "Bearer " + bob_token;
    EXPECT_EQ(env.router.dispatch(bob_get).status, 404);

    HttpRequest bob_del;
    bob_del.method = "DELETE";
    bob_del.path = "/api/v1/notes/" + note_id;
    bob_del.headers["Authorization"] = "Bearer " + bob_token;
    EXPECT_EQ(env.router.dispatch(bob_del).status, 404);

    // Alice deletes her note -> DB row & disk file both gone
    HttpRequest alice_del;
    alice_del.method = "DELETE";
    alice_del.path = "/api/v1/notes/" + note_id;
    alice_del.headers["Authorization"] = "Bearer " + alice_token;
    EXPECT_EQ(env.router.dispatch(alice_del).status, 200);
    EXPECT_FALSE(std::filesystem::exists(env.dir.path / "storage" / (note_id + ".bin")));
    EXPECT_FALSE(env.note_store.noteExists(note_id));
}

// Kiểm tra luồng HTTP thật end-to-end: đăng ký, đăng nhập, upload/list/download/remove và đăng xuất.
TEST(NotesEndToEndTest, LiveHttpClientUploadListDownloadAndRemove) {
    constexpr std::uint16_t kPort = 18088;
    const std::string base_url = "http://127.0.0.1:" + std::to_string(kPort);
    TestEnv env("secnote_notes_e2e", base_url);

    HttpServer server("127.0.0.1", kPort, env.router);
    ASSERT_TRUE(server.start());

    const auto text_file = env.dir.path / "xin_chao.txt";
    const auto bin_file = env.dir.path / "data.bin";
    const auto text_out = env.dir.path / "out" / "xin_chao.txt";
    const auto bin_out = env.dir.path / "out" / "data.bin";

    const auto text_bytes = toBytes("Nội dung ghi chú tiếng Việt 100% bí mật!");
    const auto bin_bytes = crypto::randomBytes(32768);
    writeAllBytes(text_file, text_bytes);
    writeAllBytes(bin_file, bin_bytes);

    RemoteNoteService client(base_url, /*low_cost_kdf=*/true);
    const auto reg = client.registerUser("alice_e2e", "StrongPassword9");
    ASSERT_TRUE(reg.ok) << reg.message;
    const auto login = client.login("alice_e2e", "StrongPassword9");
    ASSERT_TRUE(login.ok) << login.message;

    const auto up_text = client.upload(text_file.string());
    ASSERT_TRUE(up_text.ok) << up_text.message;
    const std::string text_id = extractIdAfterColon(up_text.message);

    const auto up_bin = client.upload(bin_file.string());
    ASSERT_TRUE(up_bin.ok) << up_bin.message;
    const std::string bin_id = extractIdAfterColon(up_bin.message);

    const auto notes = client.listNotes();
    ASSERT_EQ(notes.size(), 2u);
    EXPECT_TRUE(std::any_of(notes.begin(), notes.end(),
                            [&](const Note& n) { return n.id == text_id && n.name == "xin_chao.txt"; }));
    EXPECT_TRUE(std::any_of(notes.begin(), notes.end(),
                            [&](const Note& n) { return n.id == bin_id && n.name == "data.bin"; }));

    ASSERT_TRUE(client.download(text_id, text_out.string()).ok);
    EXPECT_EQ(readAllBytes(text_out), text_bytes);

    ASSERT_TRUE(client.download(bin_id, bin_out.string()).ok);
    EXPECT_EQ(readAllBytes(bin_out), bin_bytes);

    ASSERT_TRUE(client.remove(text_id).ok);
    EXPECT_EQ(client.listNotes().size(), 1u);

    client.logout();
    EXPECT_TRUE(client.currentUser().empty());
    server.stop();
}
