cmake_minimum_required(VERSION 3.16)
project(auth_tests CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Dùng chung module xác thực với phần mã nguồn chính
set(SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../project_02_source)
include(${SRC_DIR}/auth.cmake)

# Cần GoogleTest (Ubuntu/Debian: sudo apt install libgtest-dev, Fedora: sudo dnf install gtest-devel)
find_package(GTest REQUIRED)
find_package(Threads REQUIRED)

enable_testing()
include(GoogleTest)

# Kiểm thử các hàm xác thực
add_executable(test_auth test_auth.cpp)
target_link_libraries(test_auth PRIVATE auth GTest::gtest_main Threads::Threads)
target_compile_options(test_auth PRIVATE -Wall -Wextra)
gtest_discover_tests(test_auth)

# Kiểm thử lớp nối xác thực với giao diện NoteService (dùng MockService làm phần ghi chú)
add_executable(test_adapter test_adapter.cpp ${SRC_DIR}/mock_service.cpp)
target_link_libraries(test_adapter PRIVATE auth GTest::gtest_main Threads::Threads)
target_compile_options(test_adapter PRIVATE -Wall -Wextra)
gtest_discover_tests(test_adapter)
