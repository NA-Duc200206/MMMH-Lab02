# Module Client-Server HTTP & khung ShareService dùng chung với module auth.
# Cần: OpenSSL, SQLite3, nlohmann_json, libmicrohttpd, libcurl

if(NOT TARGET secnote_net)
    find_package(Threads REQUIRED)
    find_package(OpenSSL REQUIRED)
    find_package(SQLite3 REQUIRED)
    find_package(nlohmann_json REQUIRED)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(MICROHTTPD REQUIRED IMPORTED_TARGET libmicrohttpd)
    pkg_check_modules(CURL REQUIRED IMPORTED_TARGET libcurl)

    if(TARGET SQLite3::SQLite3)
        set(SECNOTE_SQLITE_TARGET SQLite3::SQLite3)
    else()
        set(SECNOTE_SQLITE_TARGET SQLite::SQLite3)
    endif()

    set(SRC_ROOT ${CMAKE_CURRENT_LIST_DIR}/..)

    add_library(secnote_net STATIC
        ${SRC_ROOT}/common/crypto_utils.cpp
        ${SRC_ROOT}/server/http_server.cpp
        ${SRC_ROOT}/server/server_db.cpp
        ${SRC_ROOT}/server/note_store.cpp
        ${SRC_ROOT}/server/routes.cpp
        ${SRC_ROOT}/server/share_service.cpp
        ${SRC_ROOT}/client/api_client.cpp
        ${SRC_ROOT}/client/remote_note_service.cpp
    )
    target_include_directories(secnote_net PUBLIC
        ${SRC_ROOT}
        ${SRC_ROOT}/common
        ${SRC_ROOT}/client
    )
    target_compile_features(secnote_net PUBLIC cxx_std_17)
    target_link_libraries(secnote_net PUBLIC
        auth
        OpenSSL::Crypto
        ${SECNOTE_SQLITE_TARGET}
        nlohmann_json::nlohmann_json
        PkgConfig::MICROHTTPD
        PkgConfig::CURL
        Threads::Threads
    )
    if(MSVC)
        target_compile_options(secnote_net PRIVATE /utf-8 /W4)
    else()
        target_compile_options(secnote_net PRIVATE -Wall -Wextra)
    endif()
endif()
