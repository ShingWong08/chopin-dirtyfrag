#!/bin/bash
# DirtyFrag — Google Colab / Linux one-shot build script for dfroot.ko and the debug APK.
# Usage:
#   git clone https://github.com/<owner>/chopin-dirtyfrag.git
#   cd chopin-dirtyfrag && bash build_colab.sh
set -euo pipefail

# Repository layout and upstream Xiaomi kernel source coordinates.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
KERNEL_REPO="https://github.com/MiCode/Xiaomi_Kernel_OpenSource.git"
KERNEL_BRANCH="chopin-r-oss"
KERNEL_SRC="${SCRIPT_DIR}/../kernel"
LKM_DIR="${SCRIPT_DIR}/lkm"
KO_DEST="${SCRIPT_DIR}/app/src/main/jni/ko/dfroot-chopin.ko"

# Android command-line tools archive and SDK packages required by Gradle/CMake.
CMDLINE_TOOLS_URL="https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip"
SDK_PACKAGES=("platform-tools" "platforms;android-35" "build-tools;35.0.0" "ndk;27.2.12479018" "cmake;3.22.1")

# Network timeouts so dead downloads fail fast instead of hanging CI/Colab.
DOWNLOAD_CONNECT_TIMEOUT=15
DOWNLOAD_TIMEOUT=120

# Run all build phases in order.
main() {
    ensureKernelSource
    installDependencies
    prepareKernelTree
    buildKernelModule
    setupAndroidSdk
    buildDebugApk
}

# Shallow-clone the POCO X3 GT kernel source tree if Makefile is missing.
ensureKernelSource() {
    if [ ! -f "${KERNEL_SRC}/Makefile" ]; then
        echo "Downloading kernel source (shallow clone)..."
        git clone --depth=1 --branch "${KERNEL_BRANCH}" "${KERNEL_REPO}" "${KERNEL_SRC}"
    fi
}

# Install host cross-compilation and Java build prerequisites.
installDependencies() {
    echo "=== [1/5] Installing dependencies ==="
    sudo apt-get update -qq
    sudo apt-get install -y -qq \
        gcc-aarch64-linux-gnu bc libssl-dev openjdk-17-jdk-headless wget unzip
}

# Configure and prepare kernel headers for out-of-tree module builds.
prepareKernelTree() {
    echo "=== [2/5] Preparing kernel source ==="
    cd "${KERNEL_SRC}"
    if [ ! -f .config ]; then
        make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- chopin_user_defconfig
        make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- modules_prepare
    else
        echo "Kernel already prepared, skipping."
    fi
}

# Build dfroot.ko and copy it into the Android JNI packaging directory.
buildKernelModule() {
    echo "=== [3/5] Building dfroot.ko ==="
    cd "${LKM_DIR}"
    make KERNEL_SRC="${KERNEL_SRC}" CROSS_COMPILE=aarch64-linux-gnu- ARCH=arm64
    cp dfroot.ko "${KO_DEST}"
    echo "Built: $(ls -la dfroot.ko)"
    file dfroot.ko
}

# Install Android SDK command-line tools and required SDK/NDK packages if absent.
setupAndroidSdk() {
    echo "=== [4/5] Setting up Android SDK ==="
    export ANDROID_HOME="${ANDROID_HOME:-$HOME/android-sdk}"
    if [ -d "${ANDROID_HOME}/cmdline-tools" ]; then
        echo "Android SDK already installed, skipping."
        return
    fi

    local archivePath="/tmp/cmdtools.zip"
    local extractDir
    extractDir="$(mktemp -d)"
    trap 'rm -rf "${extractDir}" "${archivePath}"' RETURN

    mkdir -p "${ANDROID_HOME}/cmdline-tools"
    wget -q \
        --connect-timeout="${DOWNLOAD_CONNECT_TIMEOUT}" \
        --timeout="${DOWNLOAD_TIMEOUT}" \
        "${CMDLINE_TOOLS_URL}" \
        -O "${archivePath}"
    unzip -q "${archivePath}" -d "${extractDir}"
    mv "${extractDir}/cmdline-tools" "${ANDROID_HOME}/cmdline-tools/latest"
    yes | "${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" --licenses > /dev/null 2>&1 || true
    "${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" "${SDK_PACKAGES[@]}"
}

# Write local.properties and build the debug APK with Gradle.
buildDebugApk() {
    echo "=== [5/5] Building APK ==="
    cd "${SCRIPT_DIR}"
    echo "sdk.dir=${ANDROID_HOME}" > local.properties
    chmod +x gradlew
    ./gradlew assembleDebug

    local apkPath="app/build/outputs/apk/debug/app-debug.apk"
    echo ""
    echo "BUILD COMPLETE"
    echo "APK: ${SCRIPT_DIR}/${apkPath}"
    echo "KO:  ${KO_DEST}"
    ls -la "${apkPath}"
}

main "$@"
