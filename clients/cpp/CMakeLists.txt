cmake_minimum_required(VERSION 3.16)
# CMake 的 project VERSION 只接受纯数字 X.Y.Z——完整 semver（含 -alpha.1 后缀）
# 以 git tag 与发布元数据为准，这里只取数字主干
project(xorevia-client-cpp LANGUAGES CXX VERSION 0.0.1)

# Header-only interface library: consumers just link `xorevia-client::xorevia-client`.
add_library(xorevia-client INTERFACE)
add_library(xorevia-client::xorevia-client ALIAS xorevia-client)

target_include_directories(xorevia-client INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)

target_compile_features(xorevia-client INTERFACE cxx_std_17)

# Windows needs Winsock for the hand-written transport (see include/xorevia/http.hpp).
if(WIN32)
    target_link_libraries(xorevia-client INTERFACE ws2_32)
endif()

# ---- tests ----

# The test binary asserts against a running server when XOREVIA_TEST_URL is set; otherwise it runs only
# the offline checks. It never spawns a process itself.
add_executable(xorevia_cpp_tests tests/test_client.cpp)
target_link_libraries(xorevia_cpp_tests PRIVATE xorevia-client::xorevia-client)

if(MSVC)
    target_compile_options(xorevia_cpp_tests PRIVATE /W4 /permissive-)
else()
    target_compile_options(xorevia_cpp_tests PRIVATE -Wall -Wextra)
endif()

enable_testing()
add_test(NAME xorevia_cpp_tests COMMAND xorevia_cpp_tests)

# ---- install (for `cmake --install`) ----

include(GNUInstallDirs)
install(TARGETS xorevia-client EXPORT xorevia-client-targets)
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT xorevia-client-targets
    NAMESPACE xorevia-client::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/xorevia-client)
