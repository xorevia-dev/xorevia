# vcpkg portfile 模板：header-only 客户端从 GitHub Release 取头文件包。
# 正式收录到 microsoft/vcpkg 时：把本目录的 vcpkg.json + portfile.cmake 提交 PR，
# 并把 SHA512 换成 vcpkg install 报错给出的实际值。
vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO xorevia-dev/xorevia-atlas
    REF clients/cpp/v${VERSION}
    SHA512 0  # 提交前替换为真实校验值
    HEAD_REF main
)

file(COPY "${SOURCE_PATH}/include/" DESTINATION "${CURRENT_PACKAGES_DIR}/include")
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE")
