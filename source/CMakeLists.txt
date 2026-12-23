cmake_minimum_required(VERSION 3.20)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(SecNote_Source LANGUAGES CXX)
    set(CMAKE_CXX_STANDARD 20)
    set(CMAKE_CXX_STANDARD_REQUIRED ON)
    set(CMAKE_CXX_EXTENSIONS OFF)
endif()
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(nlohmann_json REQUIRED)
find_package(PkgConfig REQUIRED)

pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
pkg_check_modules(MICROHTTPD REQUIRED IMPORTED_TARGET libmicrohttpd)
pkg_check_modules(CURL REQUIRED IMPORTED_TARGET libcurl)

set(SECNOTE_WARNING_FLAGS -Wall -Wextra)

# Shared common library (client & server)
add_library(secnote_common STATIC
    common/base64url.cpp
    common/crypto_aes_gcm.cpp
    common/crypto_dh.cpp
    common/share_url.cpp
)
target_include_directories(secnote_common PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(secnote_common PUBLIC
    OpenSSL::Crypto
    PkgConfig::SODIUM
    nlohmann_json::nlohmann_json
)
target_compile_options(secnote_common PRIVATE ${SECNOTE_WARNING_FLAGS})

# Server core library
add_library(secnote_server_lib STATIC
    server/db/database.cpp
    server/http/router.cpp
    server/http/http_server.cpp
    server/auth/auth_service.cpp
    server/auth/password_hasher.cpp
    server/auth/jwt_manager.cpp
    server/auth/user_repository.cpp
    server/notes/note_service.cpp
    server/e2ee/e2ee_service.cpp
    server/access_control/share_crypto.cpp
    server/access_control/share_repository.cpp
    server/access_control/share_service.cpp
    server/access_control/expiration_sweeper.cpp
    server/routes/auth_routes.cpp
    server/routes/note_routes.cpp
    server/routes/e2ee_routes.cpp
    server/routes/share_routes.cpp
)
target_link_libraries(secnote_server_lib PUBLIC
    secnote_common
    SQLite3::SQLite3
    PkgConfig::MICROHTTPD
    Threads::Threads
)
target_compile_options(secnote_server_lib PRIVATE ${SECNOTE_WARNING_FLAGS})

# Server executable
add_executable(secnote_server
    server/main_server.cpp
)
target_link_libraries(secnote_server PRIVATE secnote_server_lib)
target_compile_options(secnote_server PRIVATE ${SECNOTE_WARNING_FLAGS})

# Client core library
add_library(secnote_client_lib STATIC
    client/api_client.cpp
    client/auth_client.cpp
    client/note_client.cpp
    client/e2ee_client.cpp
    client/share_client.cpp
    client/cli_controller.cpp
)
target_link_libraries(secnote_client_lib PUBLIC
    secnote_common
    PkgConfig::CURL
)
target_compile_options(secnote_client_lib PRIVATE ${SECNOTE_WARNING_FLAGS})

# Client executable
add_executable(secnote_client
    client/main_client.cpp
)
target_link_libraries(secnote_client PRIVATE secnote_client_lib)
target_compile_options(secnote_client PRIVATE ${SECNOTE_WARNING_FLAGS})
