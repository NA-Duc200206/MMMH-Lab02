find_package(GTest REQUIRED)
include(GoogleTest)

add_executable(lab02_tests
    unit/test_base64url.cpp
    unit/test_database_and_router.cpp
    unit/test_part1_auth.cpp
    unit/test_part2_crypto.cpp
    unit/test_part3_e2ee.cpp
    unit/test_part4_access_control.cpp
)

target_link_libraries(lab02_tests PRIVATE
    lab02_server_lib
    lab02_client_lib
    GTest::gtest_main
)
target_compile_options(lab02_tests PRIVATE -Wall -Wextra)

gtest_discover_tests(lab02_tests)
