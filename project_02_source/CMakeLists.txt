cmake_minimum_required(VERSION 3.15)
project(secure_notes CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/auth.cmake)
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/net.cmake)

# Chế độ chạy cục bộ ban đầu của nhóm (CLI + AuthService + MockService).
add_executable(secure_notes
    client/main_local.cpp
    client/cli.cpp
    client/mock_service.cpp
)
target_include_directories(secure_notes PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/client)
target_link_libraries(secure_notes PRIVATE auth)

# Chế độ Client-Server thật (nối AuthService vào REST API).
add_executable(secnote_server
    server/main_server.cpp
)
target_link_libraries(secnote_server PRIVATE secnote_net auth)

add_executable(secnote_client
    client/main_client.cpp
    client/cli.cpp
)
target_link_libraries(secnote_client PRIVATE secnote_net)

foreach(target_name secure_notes secnote_server secnote_client)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /utf-8 /W4)
    else()
        target_compile_options(${target_name} PRIVATE -Wall -Wextra)
    endif()
endforeach()
