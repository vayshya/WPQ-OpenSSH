cmake_minimum_required(VERSION 3.20)
project(wpq_mayo_source_tests LANGUAGES C)

if(NOT WIN32)
    message(FATAL_ERROR "The initial MAYO stack regression harness is Windows-only.")
endif()

set(LIBOQS_SOURCE_DIR "" CACHE PATH "Pinned liboqs source tree")
if(NOT EXISTS "${LIBOQS_SOURCE_DIR}/CMakeLists.txt")
    message(FATAL_ERROR "Set LIBOQS_SOURCE_DIR to the pinned liboqs source tree.")
endif()

# Configure liboqs only to reuse its common implementation objects and
# algorithm build configuration. The test executables do not link the oqs
# library, OQS_SIG wrappers, or the product oqs.dll.
set(OQS_BUILD_ONLY_LIB ON CACHE BOOL "" FORCE)
set(OQS_USE_OPENSSL OFF CACHE BOOL "" FORCE)
set(OQS_USE_AES_OPENSSL OFF CACHE BOOL "" FORCE)
set(OQS_USE_SHA2_OPENSSL OFF CACHE BOOL "" FORCE)
set(OQS_USE_SHA3_OPENSSL OFF CACHE BOOL "" FORCE)
set(OQS_DIST_BUILD ON CACHE BOOL "" FORCE)
set(OQS_MINIMAL_BUILD "SIG_mayo" CACHE STRING "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)

add_subdirectory("${LIBOQS_SOURCE_DIR}" "${CMAKE_BINARY_DIR}/liboqs" EXCLUDE_FROM_ALL)

if(NOT TARGET common
   OR NOT TARGET xkcp_low_keccakp_1600_plain64
   OR NOT TARGET xkcp_low_keccakp_1600times4_serial)
    message(FATAL_ERROR "Expected liboqs common/XKCP source object targets were not created.")
endif()

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(LIBOQS_GENERATED_INCLUDE_DIR "${CMAKE_BINARY_DIR}/liboqs/include")

function(add_mayo_source_objects target variant variant_dir)
    set(sources
        "${variant_dir}/aes_glue.c"
        "${variant_dir}/arithmetic.c"
        "${variant_dir}/mayo.c"
        "${variant_dir}/params.c"
    )

    add_library(${target} OBJECT ${sources})
    target_include_directories(${target} PRIVATE
        "${variant_dir}"
        "${LIBOQS_SOURCE_DIR}/src/common/pqclean_shims"
        "${LIBOQS_SOURCE_DIR}/src"
        "${LIBOQS_GENERATED_INCLUDE_DIR}"
    )

    set(definitions
        "MAYO_VARIANT=${variant}"
        MAYO_BUILD_TYPE_OPT
        HAVE_RANDOMBYTES_NORETVAL
        "AES_128_CTR=pqmayo_${variant}_opt_AES_128_CTR"
        "AES_128_ECB_C=pqmayo_${variant}_opt_AES_128_ECB_C"
    )
    if(variant STREQUAL "MAYO_5")
        list(APPEND definitions HAVE_STACKEFFICIENT)
    endif()
    target_compile_definitions(${target} PRIVATE ${definitions})
    target_compile_features(${target} PRIVATE c_std_11)
endfunction()

function(add_mayo_source_test target objects variant variant_dir stack_reserve)
    add_executable(${target} test_mayo_source.c)
    target_include_directories(${target} PRIVATE
        "${variant_dir}"
        "${LIBOQS_SOURCE_DIR}/src/common/pqclean_shims"
        "${LIBOQS_SOURCE_DIR}/src"
        "${LIBOQS_GENERATED_INCLUDE_DIR}"
    )

    set(definitions
        "MAYO_VARIANT=${variant}"
        MAYO_BUILD_TYPE_OPT
        HAVE_RANDOMBYTES_NORETVAL
        "AES_128_CTR=pqmayo_${variant}_opt_AES_128_CTR"
        "AES_128_ECB_C=pqmayo_${variant}_opt_AES_128_ECB_C"
    )
    if(variant STREQUAL "MAYO_5")
        list(APPEND definitions HAVE_STACKEFFICIENT)
    endif()
    target_compile_definitions(${target} PRIVATE ${definitions})
    target_compile_features(${target} PRIVATE c_std_11)

    # These are the algorithm sources plus the same common and XKCP low-level
    # implementation objects used by liboqs. Deliberately do not link target oqs.
    target_link_libraries(${target} PRIVATE
        ${objects}
        common
        xkcp_low_keccakp_1600_plain64
        xkcp_low_keccakp_1600times4_serial
    )

    if(CMAKE_C_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC" OR MSVC)
        target_link_options(${target} PRIVATE "/STACK:${stack_reserve}")
    else()
        message(FATAL_ERROR "Use an MSVC-compatible linker to set the exact PE stack reserve.")
    endif()

    set_target_properties(${target} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}"
        RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}"
    )
endfunction()

set(mayo2_dir "${LIBOQS_SOURCE_DIR}/src/sig/mayo/pqmayo_mayo-2_opt")
set(mayo5_dir "${LIBOQS_SOURCE_DIR}/src/sig/mayo/pqmayo_mayo-5_opt")

add_mayo_source_objects(mayo2_source_objects MAYO_2 "${mayo2_dir}")
add_mayo_source_objects(mayo5_source_objects MAYO_5 "${mayo5_dir}")

add_mayo_source_test(mayo2_source_test mayo2_source_objects MAYO_2 "${mayo2_dir}" 1048576)
add_mayo_source_test(mayo5_source_test_1m mayo5_source_objects MAYO_5 "${mayo5_dir}" 1048576)
add_mayo_source_test(mayo5_source_test_2m mayo5_source_objects MAYO_5 "${mayo5_dir}" 2097152)
