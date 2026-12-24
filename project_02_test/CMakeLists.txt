cmake_minimum_required(VERSION 3.16)
project(auth_tests CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../project_02_source)
include(${SRC_DIR}/cmake/auth.cmake)
include(${SRC_DIR}/cmake/net.cmake)

find_package(GTest REQUIRED)
find_package(Threads REQUIRED)

enable_testing()
include(GoogleTest)

add_executable(test_auth test_auth.cpp)
target_link_libraries(test_auth PRIVATE auth GTest::gtest_main Threads::Threads)
target_compile_options(test_auth PRIVATE -Wall -Wextra)
gtest_discover_tests(test_auth)

add_executable(test_adapter test_adapter.cpp ${SRC_DIR}/client/mock_service.cpp)
target_include_directories(test_adapter PRIVATE ${SRC_DIR}/client)
target_link_libraries(test_adapter PRIVATE auth GTest::gtest_main Threads::Threads)
target_compile_options(test_adapter PRIVATE -Wall -Wextra)
gtest_discover_tests(test_adapter)

add_executable(test_server_http test_server_http.cpp)
target_link_libraries(test_server_http PRIVATE secnote_net auth GTest::gtest_main Threads::Threads)
target_compile_options(test_server_http PRIVATE -Wall -Wextra)
gtest_discover_tests(test_server_http)

add_executable(test_note_encryption test_note_encryption.cpp)
target_link_libraries(test_note_encryption PRIVATE secnote_net auth GTest::gtest_main Threads::Threads)
target_compile_options(test_note_encryption PRIVATE -Wall -Wextra)
gtest_discover_tests(test_note_encryption)

add_executable(test_access_control test_access_control.cpp)
target_link_libraries(test_access_control PRIVATE secnote_net auth GTest::gtest_main Threads::Threads)
target_compile_options(test_access_control PRIVATE -Wall -Wextra)
gtest_discover_tests(test_access_control)

add_executable(test_e2ee test_e2ee.cpp)
target_link_libraries(test_e2ee PRIVATE secnote_net auth GTest::gtest_main Threads::Threads)
target_compile_options(test_e2ee PRIVATE -Wall -Wextra)
gtest_discover_tests(test_e2ee)
