#include "auth_service.h"
#include "common/crypto_utils.h"
#include "server/http_server.h"
#include "server/note_store.h"
#include "server/routes.h"
#include "server/server_db.h"
#include "server/share_service.h"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <sqlite3.h>

#include <filesystem>
#include <mutex>
#include <set>
#include <string>

using secnote::http::HttpRequest;
using secnote::http::HttpResponse;
using secnote::http::HttpRouter;
using secnote::server::NoteStore;
using secnote::server::ServerDb;
using secnote::server::ShareService;
using secnote::server::registerRoutes;
using secnote::server::verifyBearer;

namespace {

// Liệt kê tên toàn bộ bảng hiện có trong cơ sở dữ liệu SQLite.
std::set<std::string> listTables(ServerDb& db) {
    std::set<std::string> tables;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db.handle(), "SELECT name FROM sqlite_master WHERE type='table';",
                           -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char* name = sqlite3_column_text(stmt, 0);
            if (name != nullptr) tables.insert(reinterpret_cast<const char*>(name));
        }
        sqlite3_finalize(stmt);
    }
    return tables;
}

}  // namespace

// Kiểm tra schema khởi tạo đủ các bảng user_kdf_salts, notes, e2ee_public_keys, e2ee_shares, share_links.
TEST(ServerDbTest, InitializesNoteE2eeAndShareTables) {
    ServerDb db(":memory:");
    db.initializeSchema();
    const auto tables = listTables(db);
    EXPECT_EQ(tables.count("user_kdf_salts"), 1u);
    EXPECT_EQ(tables.count("notes"), 1u);
    EXPECT_EQ(tables.count("e2ee_public_keys"), 1u);
    EXPECT_EQ(tables.count("e2ee_shares"), 1u);
    EXPECT_EQ(tables.count("share_links"), 1u);
}

// Kiểm tra HttpRouter tách đúng path param, query param và trả 404 khi không khớp route.
TEST(HttpRouterTest, DispatchesParamsQueryAndNotFound) {
    HttpRouter router;
    router.get("/api/v1/shares/:share_id", [](const HttpRequest& req) {
        return HttpResponse::json(200,
                                  nlohmann::json{
                                      {"share_id", req.path_params.at("share_id")},
                                      {"exp", req.query_params.at("exp")},
                                  });
    });

    HttpRequest req;
    req.method = "GET";
    req.path = "/api/v1/shares/id123";
    req.raw_query = "exp=1790000000";
    const auto resp = router.dispatch(req);
    EXPECT_EQ(resp.status, 200);
    const auto j = nlohmann::json::parse(resp.body);
    EXPECT_EQ(j["share_id"], "id123");
    EXPECT_EQ(j["exp"], "1790000000");

    HttpRequest miss;
    miss.method = "GET";
    miss.path = "/api/v1/missing";
    EXPECT_EQ(router.dispatch(miss).status, 404);
}

// Kiểm tra tích hợp đăng ký, đăng nhập (kèm kdf_salt_b64), xác thực Bearer token và đăng xuất qua AuthService thật.
TEST(AuthRoutesIntegrationTest, RegisterLoginVerifyAndLogoutWithRealAuthService) {
    PasswordHasher hasher("test-pepper-at-least-16-bytes!", PasswordHasher::Cost::Low);
    TokenService tokens("test-jwt-secret-must-be-at-least-32-bytes!!", 3600);
    UserStore store(":memory:");
    AuthService auth(store, hasher, tokens);
    std::mutex auth_mu;
    ServerDb db(":memory:");
    db.initializeSchema();
    const auto temp_dir =
        std::filesystem::temp_directory_path() / "secnote_test_auth_routes_storage";
    std::filesystem::remove_all(temp_dir);
    NoteStore note_store(db, temp_dir);
    ShareService share_service(db, note_store, "http://127.0.0.1:8080");

    HttpRouter router;
    registerRoutes(router, auth, auth_mu, db, note_store, share_service);

    HttpRequest reg;
    reg.method = "POST";
    reg.path = "/api/v1/auth/register";
    reg.body = R"({"username":"alice_01","password":"StrongPassword9"})";
    EXPECT_EQ(router.dispatch(reg).status, 201);
    EXPECT_EQ(router.dispatch(reg).status, 409);

    HttpRequest bad_login;
    bad_login.method = "POST";
    bad_login.path = "/api/v1/auth/login";
    bad_login.body = R"({"username":"alice_01","password":"WrongPassword9"})";
    EXPECT_EQ(router.dispatch(bad_login).status, 401);

    HttpRequest login;
    login.method = "POST";
    login.path = "/api/v1/auth/login";
    login.body = R"({"username":"alice_01","password":"StrongPassword9"})";
    const auto login_resp = router.dispatch(login);
    ASSERT_EQ(login_resp.status, 200);
    const auto login_json = nlohmann::json::parse(login_resp.body);
    const std::string token = login_json.at("token").get<std::string>();
    const auto salt =
        secnote::crypto::fromBase64(login_json.at("kdf_salt_b64").get<std::string>());
    ASSERT_FALSE(token.empty());
    ASSERT_TRUE(salt.has_value());
    EXPECT_EQ(salt->size(), secnote::crypto::kKdfSaltBytes);

    HttpRequest authed_req;
    authed_req.headers["Authorization"] = "Bearer " + token;
    const auto session = verifyBearer(authed_req, auth, auth_mu);
    ASSERT_TRUE(session.has_value());
    EXPECT_EQ(session->username, "alice_01");

    HttpRequest logout;
    logout.method = "POST";
    logout.path = "/api/v1/auth/logout";
    logout.headers["Authorization"] = "Bearer " + token;
    EXPECT_EQ(router.dispatch(logout).status, 200);
    EXPECT_FALSE(verifyBearer(authed_req, auth, auth_mu).has_value());

    std::filesystem::remove_all(temp_dir);
}
