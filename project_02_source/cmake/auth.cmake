# Module xác thực (Phần 1): băm mật khẩu (Argon2id), JWT, SQLite.
# Dùng trong CMakeLists.txt chính:
#   include(cmake/auth.cmake)
#   target_link_libraries(<tên chương trình> PRIVATE auth)
# Cần: libsodium, SQLite3  (Ubuntu: sudo apt install libsodium-dev libsqlite3-dev)

if(NOT TARGET auth)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
    find_package(SQLite3 REQUIRED)

    if(TARGET SQLite3::SQLite3)
        set(SECNOTE_SQLITE_TARGET SQLite3::SQLite3)
    else()
        set(SECNOTE_SQLITE_TARGET SQLite::SQLite3)
    endif()

    set(AUTH_DIR ${CMAKE_CURRENT_LIST_DIR}/../auth)
    set(COMMON_DIR ${CMAKE_CURRENT_LIST_DIR}/../common)

    add_library(auth STATIC
        ${AUTH_DIR}/secret_file.cpp
        ${AUTH_DIR}/password_hasher.cpp
        ${AUTH_DIR}/token_service.cpp
        ${AUTH_DIR}/user_store.cpp
        ${AUTH_DIR}/auth_service.cpp
        ${AUTH_DIR}/auth_note_service.cpp
    )
    target_include_directories(auth PUBLIC ${AUTH_DIR} ${COMMON_DIR})
    target_compile_features(auth PUBLIC cxx_std_17)
    target_link_libraries(auth PUBLIC PkgConfig::SODIUM ${SECNOTE_SQLITE_TARGET})
    target_compile_options(auth PRIVATE -Wall -Wextra -Wpedantic)
endif()
