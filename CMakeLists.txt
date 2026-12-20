cmake_minimum_required(VERSION 3.20)

project(junq-messenger VERSION 0.1.0 LANGUAGES C)

option(JUNQ_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(JUNQ_BUILD_TESTS "Build the test suite" ON)
option(JUNQ_BUILD_TOOLS "Build junq-node, junq-client and junqctl" ON)
option(JUNQ_WITH_JNET "Build the jnet transport adapter" ON)
option(JUNQ_BUILD_FUZZERS "Build fuzz targets (libFuzzer or standalone)" OFF)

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
    src/core/policy.c
    src/crypto/junq_crypto.c
    src/crypto/identity.c
    src/crypto/identity_file.c
    src/onion/envelope.c
    src/onion/cell.c
    src/onion/replay.c
    src/onion/onion.c
    src/proxy/proxy.c
    src/proxy/proxy_stream.c
    src/proxy/proxy_bridge.c
    src/storage/storage.c
    src/storage/storage_file.c
    src/storage/blind.c
    src/storage/bs_sync.c
    src/storage/bs_sync_net.c
    src/storage/bs_sync_proxy.c
    src/storage/bs_sync_worker.c
    src/storage/bs_params_net.c
    src/storage/bs_adaptive.c
    src/beacon/beacon.c
    src/beacon/seedchain.c
    src/beacon/seed_history.c
    src/beacon/pow.c
    src/service/service.c
    src/service/service_policy.c
    src/client/client.c
    src/circuit/circuit_wire.c
    src/cover/cover.c
    src/mesh/mesh.c
    src/net/node_id.c
    src/net/descriptor.c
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

if(JUNQ_WITH_JNET)
    set(JUNQ_JNET_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/jnet")
    if(NOT EXISTS "${JUNQ_JNET_DIR}/CMakeLists.txt")
        message(FATAL_ERROR
            "third_party/jnet is missing. Add the read-only jnet snapshot "
            "(commit 3d9b01b) or configure with -DJUNQ_WITH_JNET=OFF.")
    endif()

    set(JNET_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(JNET_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
    set(JNET_BUILD_NETSTACK OFF CACHE BOOL "" FORCE)
    set(JNET_BUILD_FUZZERS OFF CACHE BOOL "" FORCE)
    set(JNET_WARNINGS_AS_ERRORS ON CACHE BOOL "" FORCE)
    set(JNET_USE_CCACHE OFF CACHE BOOL "" FORCE)

    add_subdirectory("${JUNQ_JNET_DIR}" "${CMAKE_BINARY_DIR}/jnet"
                     EXCLUDE_FROM_ALL)

    target_sources(junq_core PRIVATE src/transport/jnet.c)
    target_link_libraries(junq_core PRIVATE jnet)
    target_compile_definitions(junq_core PRIVATE JUNQ_WITH_JNET=1)
endif()

if(JUNQ_BUILD_TOOLS)
    add_executable(junq-node tools/junq_node.c tools/cli_common.c)
    target_link_libraries(junq-node PRIVATE junq_core)
    target_include_directories(junq-node PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tools
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(JUNQ_WITH_JNET)
        target_link_libraries(junq-node PRIVATE jnet)
    endif()
    junq_set_warnings(junq-node)

    add_executable(junq-client tools/junq_client.c tools/cli_common.c)
    target_link_libraries(junq-client PRIVATE junq_core)
    target_include_directories(junq-client PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tools
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(JUNQ_WITH_JNET)
        target_link_libraries(junq-client PRIVATE jnet)
    endif()
    junq_set_warnings(junq-client)

    add_executable(junq-seed-snapshot tools/junq_seed_snapshot.c)
    target_link_libraries(junq-seed-snapshot PRIVATE junq_core)
    junq_set_warnings(junq-seed-snapshot)

    add_executable(junqctl tools/junqctl.c)
    target_link_libraries(junqctl PRIVATE junq_core)
    if(WIN32)
        target_link_libraries(junqctl PRIVATE ws2_32)
    endif()
    junq_set_warnings(junqctl)
endif()

if(JUNQ_BUILD_TESTS)
    enable_testing()

    set(JUNQ_TEST_SOURCES
        tests/test_status.c
        tests/test_clock.c
        tests/test_buf.c
        tests/test_config.c
        tests/test_policy.c
        tests/test_roles.c
        tests/test_descriptor.c
        tests/test_service_policy.c
        tests/test_trust.c
        tests/test_circuit_wire.c
        tests/test_loopback.c
        tests/test_crypto.c
        tests/test_identity.c
        tests/test_identity_file.c
        tests/test_envelope.c
        tests/test_cell.c
        tests/test_replay.c
        tests/test_onion.c
        tests/test_pow.c
        tests/test_beacon.c
        tests/test_seedchain.c
        tests/test_proxy.c
        tests/test_proxy_transport.c
        tests/test_proxy_stream.c
        tests/test_proxy_bridge.c
        tests/test_seed_history.c
        tests/test_storage.c
        tests/test_storage_persist.c
        tests/test_storage_file.c
        tests/test_blind_service.c
        tests/test_blind_transport.c
        tests/test_bs_sync.c
        tests/test_bs_sync_net.c
        tests/test_bs_params_net.c
        tests/test_bs_adaptive.c
        tests/test_bs_calibration.c
        tests/test_m6_integration.c
        tests/test_m6_cross_federation.c
        tests/test_m6_sync_worker.c
        tests/test_m6_seed_bootstrap.c
        tests/test_m6_delay_budget.c
        tests/test_e2e_onion.c
        tests/test_mesh.c
        tests/test_forward_delay.c
        tests/test_map_pow.c
    )

    foreach(test_source IN LISTS JUNQ_TEST_SOURCES)
        get_filename_component(test_name "${test_source}" NAME_WE)
        add_executable(${test_name} ${test_source})
        target_link_libraries(${test_name} PRIVATE junq_core)
        target_include_directories(${test_name}
            PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
        junq_set_warnings(${test_name})
        add_test(NAME ${test_name} COMMAND ${test_name})
    endforeach()

    if(JUNQ_WITH_JNET)
        add_executable(test_jnet_transport tests/test_jnet_transport.c)
        target_link_libraries(test_jnet_transport PRIVATE junq_core jnet)
        junq_set_warnings(test_jnet_transport)
        add_test(NAME test_jnet_transport COMMAND test_jnet_transport)
        add_test(NAME test_jnet_transport_tls COMMAND test_jnet_transport)
        set_tests_properties(test_jnet_transport_tls PROPERTIES
            ENVIRONMENT "JUNQ_TRANSPORT=tls")
    endif()
endif()

if(JUNQ_BUILD_FUZZERS)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        message(FATAL_ERROR
            "JUNQ_BUILD_FUZZERS requires GCC or Clang")
    endif()
    set(JUNQ_FUZZ_TARGETS
        fuzz_config
        fuzz_cell
        fuzz_envelope
        fuzz_descriptor
        fuzz_circuit
        fuzz_trust
        fuzz_onion
        fuzz_seedchain
        fuzz_proxy
        fuzz_storage
    )
    foreach(fuzz_name IN LISTS JUNQ_FUZZ_TARGETS)
        if(CMAKE_C_COMPILER_ID MATCHES "Clang")
            add_executable(${fuzz_name} fuzz/${fuzz_name}.c)
            target_compile_options(${fuzz_name} PRIVATE
                -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
            target_link_options(${fuzz_name} PRIVATE
                -fsanitize=fuzzer,address,undefined)
        else()
            add_executable(${fuzz_name}
                fuzz/${fuzz_name}.c fuzz/fuzz_main.c)
            target_compile_options(${fuzz_name} PRIVATE
                -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(${fuzz_name} PRIVATE
                -fsanitize=address,undefined)
        endif()
        target_link_libraries(${fuzz_name} PRIVATE junq_core)
        target_include_directories(${fuzz_name}
            PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
                    ${CMAKE_CURRENT_SOURCE_DIR}/fuzz)
        junq_set_warnings(${fuzz_name})
    endforeach()
endif()
