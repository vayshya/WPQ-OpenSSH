vcpkg_check_linkage(ONLY_DYNAMIC_LIBRARY)

vcpkg_from_git(
    OUT_SOURCE_PATH SOURCE_PATH
    URL https://github.com/open-quantum-safe/liboqs.git
    REF b1cbbb105ca2e1822ccbf8e981cd7a966ec23244
)

# clang-cl uses the MSVC command-line frontend, but CMake identifies it as Clang.
# liboqs Qruov currently checks only C_COMPILER_ID and incorrectly emits GNU -include.
set(_qruov_cmake_file "${SOURCE_PATH}/src/sig/qruov/CMakeLists.txt")
file(READ "${_qruov_cmake_file}" _qruov_cmake)
set(_qruov_include_expr [=[$<$<C_COMPILER_ID:MSVC>:/FInamespace.h> $<$<NOT:$<C_COMPILER_ID:MSVC>>:-include> $<$<NOT:$<C_COMPILER_ID:MSVC>>:namespace.h>]=])
string(FIND "${_qruov_cmake}" "${_qruov_include_expr}" _qruov_expr_index)
if(_qruov_expr_index EQUAL -1)
    message(FATAL_ERROR "Expected Qruov namespace include expression was not found; review the liboqs source revision.")
endif()
set(_qruov_include_block [=[
if(CMAKE_C_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
    set(_QRUOV_FORCE_INCLUDE /FInamespace.h)
else()
    set(_QRUOV_FORCE_INCLUDE -include namespace.h)
endif()
]=])
string(REPLACE "set(_QRUOV_OBJS \"\")" "set(_QRUOV_OBJS \"\")\n${_qruov_include_block}" _qruov_cmake "${_qruov_cmake}")
set(_qruov_include_replacement [=[${_QRUOV_FORCE_INCLUDE}]=])
string(REPLACE "${_qruov_include_expr}" "${_qruov_include_replacement}" _qruov_cmake "${_qruov_cmake}")
string(FIND "${_qruov_cmake}" "${_qruov_include_expr}" _qruov_remaining)
if(NOT _qruov_remaining EQUAL -1)
    message(FATAL_ERROR "Not all Qruov namespace include expressions were replaced for clang-cl.")
endif()
file(WRITE "${_qruov_cmake_file}" "${_qruov_cmake}")

vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        -DBUILD_SHARED_LIBS=ON
        -DOQS_BUILD_ONLY_LIB=ON
        -DOQS_DIST_BUILD=ON
        -DOQS_USE_OPENSSL=OFF
        -DOQS_ENABLE_KEM_BIKE=OFF
        -DOQS_ENABLE_SIG_SDITH=OFF
        -DOQS_ENABLE_KEM_ML_KEM=ON
        -DOQS_ENABLE_SIG_ML_DSA=ON
        -DOQS_ENABLE_SIG_QRUOV=ON
        -DOQS_ENABLE_SIG_SQISIGN=OFF
)

vcpkg_cmake_install()
vcpkg_fixup_pkgconfig()
file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/debug/include")
vcpkg_cmake_config_fixup(CONFIG_PATH lib/cmake/liboqs)
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE.txt")
