cmake_minimum_required(VERSION 3.20)
project(MMMH_Lab02 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(BUILD_TESTING "Build unit and integration tests" ON)

add_subdirectory(source)

if(BUILD_TESTING)
    enable_testing()
    add_subdirectory(test)
endif()
