cmake_minimum_required(VERSION 3.20)

project(junq-messenger VERSION 0.1.0 LANGUAGES C)

option(JUNQ_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(JUNQ_BUILD_TESTS "Build the test suite" ON)
option(JUNQ_BUILD_TOOLS "Build junq-node, junq-client and junqctl" ON)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE "Debug" CACHE STRING "Build type" FORCE)
endif()

include(cmake/junq_warnings.cmake)

add_library(junq_core STATIC
    src/core/status.c
    src/core/clock.c
    src/core/buf.c
    src/core/config.c
    src/net/node_id.c
    src/net/roles.c
    src/transport/transport.c
    src/transport/loopback.c
)

target_include_directories(junq_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

junq_set_warnings(junq_core)

if(JUNQ_BUILD_TOOLS)
    add_executable(junq-node tools/junq_node.c)
    target_link_libraries(junq-node PRIVATE junq_core)
    junq_set_warnings(junq-node)

    add_executable(junq-client tools/junq_client.c)
    target_link_libraries(junq-client PRIVATE junq_core)
    junq_set_warnings(junq-client)

    add_executable(junqctl tools/junqctl.c)
    target_link_libraries(junqctl PRIVATE junq_core)
    junq_set_warnings(junqctl)
endif()

if(JUNQ_BUILD_TESTS)
    enable_testing()

    set(JUNQ_TEST_SOURCES
        tests/test_status.c
        tests/test_clock.c
        tests/test_buf.c
        tests/test_config.c
        tests/test_roles.c
        tests/test_loopback.c
    )

    foreach(test_source IN LISTS JUNQ_TEST_SOURCES)
        get_filename_component(test_name "${test_source}" NAME_WE)
        add_executable(${test_name} ${test_source})
        target_link_libraries(${test_name} PRIVATE junq_core)
        junq_set_warnings(${test_name})
        add_test(NAME ${test_name} COMMAND ${test_name})
    endforeach()
endif()
