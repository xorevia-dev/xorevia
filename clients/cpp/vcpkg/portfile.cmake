# vcpkg portfile 模板：header-only 客户端从 GitHub Release 取头文件包。
# 正式收录到 microsoft/vcpkg 时：把本目录的 vcpkg.json + portfile.cmake 提交 PR，
# 并把 SHA512 换成 vcpkg install 报错给出的实际值。
# 正式收录到 microsoft/vcpkg 前必须填入发布资产的真实 SHA512；占位值直接失败，
# 避免“校验通过”实际没有校验。
set(XOREVIA_CPP_SHA512 "0")
if(NOT XOREVIA_CPP_SHA512 MATCHES "^[0-9a-fA-F]{128}$")
    message(FATAL_ERROR "XOREVIA_CPP_SHA512 尚未配置为真实发布资产的 SHA512")
endif()

vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO xorevia-dev/xorevia
    REF clients/cpp/v${VERSION}
    SHA512 ${XOREVIA_CPP_SHA512}
    HEAD_REF main
)

file(COPY "${SOURCE_PATH}/include/" DESTINATION "${CURRENT_PACKAGES_DIR}/include")
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE")
