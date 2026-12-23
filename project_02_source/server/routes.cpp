#include "server/routes.h"

#include <nlohmann/json.hpp>

#include <string>

namespace secnote::server {

std::optional<Session> verifyBearer(const http::HttpRequest& req,
                                    AuthService& auth,
                                    std::mutex& auth_mu) {
    const auto token = req.getBearerToken();
    if (!token.has_value()) return std::nullopt;
    std::lock_guard<std::mutex> lock(auth_mu);
    return auth.verifyToken(*token);
}

void registerRoutes(http::HttpRouter& router,
                    AuthService& auth,
                    std::mutex& auth_mu,
                    ServerDb& db,
                    ShareService& share_service) {
    (void)db;
    (void)share_service;

    // Health check
    router.get("/api/v1/health", [](const http::HttpRequest&) {
        return http::HttpResponse::json(200, nlohmann::json{{"status", "ok"}});
    });

    // Part 1 - Auth (nối thật vào AuthService của nhóm)
    router.post("/api/v1/auth/register", [&auth, &auth_mu](const http::HttpRequest& req) {
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (const nlohmann::json::exception&) {
            return http::HttpResponse::error(400, "INVALID_JSON", "JSON không hợp lệ.");
        }
        if (!body.contains("username") || !body.at("username").is_string() ||
            !body.contains("password") || !body.at("password").is_string()) {
            return http::HttpResponse::error(400, "INVALID_INPUT", "Thiếu username hoặc password.");
        }

        AuthResult res;
        {
            std::lock_guard<std::mutex> lock(auth_mu);
            res = auth.registerUser(body.at("username").get<std::string>(),
                                    body.at("password").get<std::string>());
        }
        if (!res.ok) {
            const int status = (res.message.find("tồn tại") != std::string::npos) ? 409 : 400;
            return http::HttpResponse::error(status, "REGISTER_FAILED", res.message);
        }
        return http::HttpResponse::json(201, nlohmann::json{{"ok", true}, {"message", res.message}});
    });

    router.post("/api/v1/auth/login", [&auth, &auth_mu](const http::HttpRequest& req) {
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (const nlohmann::json::exception&) {
            return http::HttpResponse::error(400, "INVALID_JSON", "JSON không hợp lệ.");
        }
        if (!body.contains("username") || !body.at("username").is_string() ||
            !body.contains("password") || !body.at("password").is_string()) {
            return http::HttpResponse::error(400, "INVALID_INPUT", "Thiếu username hoặc password.");
        }

        AuthResult res;
        {
            std::lock_guard<std::mutex> lock(auth_mu);
            res = auth.login(body.at("username").get<std::string>(),
                             body.at("password").get<std::string>());
        }
        if (!res.ok) {
            return http::HttpResponse::error(401, "LOGIN_FAILED", res.message);
        }
        return http::HttpResponse::json(
            200, nlohmann::json{{"ok", true}, {"token", res.token}, {"message", res.message}});
    });

    router.post("/api/v1/auth/logout", [&auth, &auth_mu](const http::HttpRequest& req) {
        const auto token = req.getBearerToken();
        if (!token.has_value()) {
            return http::HttpResponse::error(401, "UNAUTHORIZED", "Thiếu Bearer token.");
        }
        AuthResult res;
        {
            std::lock_guard<std::mutex> lock(auth_mu);
            res = auth.logout(*token);
        }
        if (!res.ok) {
            return http::HttpResponse::error(401, "LOGOUT_FAILED", res.message);
        }
        return http::HttpResponse::json(200, nlohmann::json{{"ok", true}, {"message", res.message}});
    });

    // Part 2 - Notes (TODO)
    router.post("/api/v1/notes", [](const http::HttpRequest&) {
        return http::HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 2 - upload note");
    });
    router.get("/api/v1/notes", [](const http::HttpRequest&) {
        return http::HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 2 - list notes");
    });
    router.get("/api/v1/notes/:note_id", [](const http::HttpRequest&) {
        return http::HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 2 - get note");
    });
    router.del("/api/v1/notes/:note_id", [](const http::HttpRequest&) {
        return http::HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 2 - delete note");
    });

    // Part 3 - E2EE (TODO)
    router.put("/api/v1/e2ee/public-key", [](const http::HttpRequest&) {
        return http::HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 3 - put public key");
    });
    router.get("/api/v1/e2ee/public-key/:username", [](const http::HttpRequest&) {
        return http::HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 3 - get public key");
    });
    router.post("/api/v1/e2ee/shares", [](const http::HttpRequest&) {
        return http::HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 3 - create e2ee share");
    });
    router.get("/api/v1/e2ee/shares", [](const http::HttpRequest&) {
        return http::HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 3 - list e2ee shares");
    });
    router.del("/api/v1/e2ee/shares/:e2ee_share_id", [](const http::HttpRequest&) {
        return http::HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 3 - revoke e2ee share");
    });

    // Part 4 - Time-sensitive Share URLs (TODO)
    router.post("/api/v1/shares", [](const http::HttpRequest&) {
        return http::HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 4 - create share link");
    });
    router.get("/api/v1/shares", [](const http::HttpRequest&) {
        return http::HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 4 - list share links");
    });
    router.get("/api/v1/shares/:share_id", [](const http::HttpRequest&) {
        return http::HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 4 - access share link");
    });
    router.del("/api/v1/shares/:share_id", [](const http::HttpRequest&) {
        return http::HttpResponse::error(501, "NOT_IMPLEMENTED", "TODO: Part 4 - revoke share link");
    });
}

}  // namespace secnote::server
