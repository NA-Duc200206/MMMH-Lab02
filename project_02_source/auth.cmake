# Module xác thực: băm mật khẩu (Argon2id), JWT, SQLite.
# Dùng trong CMakeLists.txt chính:
#   include(auth.cmake)
#   target_link_libraries(<tên chương trình> PRIVATE auth)
# Cần: libsodium, SQLite3  (Ubuntu: sudo apt install libsodium-dev libsqlite3-dev)

if(NOT TARGET auth)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
    find_package(SQLite3 REQUIRED)

    add_library(auth STATIC
        ${CMAKE_CURRENT_LIST_DIR}/secret_file.cpp
        ${CMAKE_CURRENT_LIST_DIR}/password_hasher.cpp
        ${CMAKE_CURRENT_LIST_DIR}/token_service.cpp
        ${CMAKE_CURRENT_LIST_DIR}/user_store.cpp
        ${CMAKE_CURRENT_LIST_DIR}/auth_service.cpp
        ${CMAKE_CURRENT_LIST_DIR}/auth_note_service.cpp)
    target_include_directories(auth PUBLIC ${CMAKE_CURRENT_LIST_DIR})
    target_compile_features(auth PUBLIC cxx_std_17)
    target_link_libraries(auth PUBLIC PkgConfig::SODIUM SQLite::SQLite3)
    target_compile_options(auth PRIVATE -Wall -Wextra -Wpedantic)
endif()
