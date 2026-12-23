#include "server/db/database.h"
#include "server/http/router.h"

#include <gtest/gtest.h>
#include <sqlite3.h>

#include <set>
#include <string>

using secnote::server::Database;
using secnote::server::HttpRequest;
using secnote::server::HttpResponse;
using secnote::server::HttpRouter;

namespace {

std::set<std::string> listTables(Database& db) {
    std::set<std::string> tables;
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "SELECT name FROM sqlite_master WHERE type='table';";
    if (sqlite3_prepare_v2(db.handle(), sql, -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char* name = sqlite3_column_text(stmt, 0);
            if (name != nullptr) {
                tables.insert(reinterpret_cast<const char*>(name));
            }
        }
        sqlite3_finalize(stmt);
    }
    return tables;
}

}  // namespace

TEST(DatabaseTest, InitializesAllRequiredTablesAndForeignKeys) {
    Database db(":memory:");
    db.initializeSchema();

    const auto tables = listTables(db);
    EXPECT_TRUE(tables.contains("users"));
    EXPECT_TRUE(tables.contains("notes"));
    EXPECT_TRUE(tables.contains("e2ee_shares"));
    EXPECT_TRUE(tables.contains("share_links"));

    sqlite3_stmt* stmt = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(db.handle(), "PRAGMA foreign_keys;", -1, &stmt, nullptr),
              SQLITE_OK);
    ASSERT_EQ(sqlite3_step(stmt), SQLITE_ROW);
    EXPECT_EQ(sqlite3_column_int(stmt, 0), 1);
    sqlite3_finalize(stmt);
}

TEST(HttpRouterTest, DispatchesStaticParameterizedAndNotFoundRoutes) {
    HttpRouter router;
    router.get("/api/v1/health", [](const HttpRequest&) {
        return HttpResponse::json(200, nlohmann::json{{"status", "ok"}});
    });
    router.get("/api/v1/shares/:share_id", [](const HttpRequest& req) {
        return HttpResponse::json(
            200, nlohmann::json{
                     {"share_id", req.path_params.at("share_id")},
                     {"exp", req.query_params.at("exp")},
                 });
    });
    router.get("/api/v1/shares/:share_id/meta", [](const HttpRequest& req) {
        return HttpResponse::json(200, nlohmann::json{
                                           {"meta_for", req.path_params.at("share_id")},
                                       });
    });

    HttpRequest health_req;
    health_req.method = "GET";
    health_req.path = "/api/v1/health";
    const auto health_resp = router.dispatch(health_req);
    EXPECT_EQ(health_resp.status, 200);

    HttpRequest share_req;
    share_req.method = "GET";
    share_req.path = "/api/v1/shares/abc123";
    share_req.raw_query = "exp=1790000000&sig=xyz";
    const auto share_resp = router.dispatch(share_req);
    EXPECT_EQ(share_resp.status, 200);
    const auto share_json = nlohmann::json::parse(share_resp.body);
    EXPECT_EQ(share_json["share_id"], "abc123");
    EXPECT_EQ(share_json["exp"], "1790000000");

    HttpRequest meta_req;
    meta_req.method = "GET";
    meta_req.path = "/api/v1/shares/abc123/meta";
    const auto meta_resp = router.dispatch(meta_req);
    EXPECT_EQ(meta_resp.status, 200);
    EXPECT_EQ(nlohmann::json::parse(meta_resp.body)["meta_for"], "abc123");

    HttpRequest miss_req;
    miss_req.method = "GET";
    miss_req.path = "/api/v1/unknown";
    EXPECT_EQ(router.dispatch(miss_req).status, 404);
}
