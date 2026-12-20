#!/bin/bash
# DirtyFrag — Google Colab / Linux 一鍵構建腳本
# 使用方式：在 Colab notebook 裡跑：
#   !git clone https://github.com/<你的用戶名>/chopin-dirtyfrag.git
#   !cd chopin-dirtyfrag && bash build_colab.sh
#
# 或者在任何 Ubuntu/Debian 機器上直接跑。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
KERNEL_REPO="https://github.com/MiCode/Xiaomi_Kernel_OpenSource.git"
KERNEL_BRANCH="chopin-r-oss"
KERNEL_SRC="${SCRIPT_DIR}/../kernel"
LKM_DIR="${SCRIPT_DIR}/lkm"

# Download kernel source if not present
if [ ! -d "$KERNEL_SRC/Makefile" ]; then
    echo "Downloading kernel source (shallow clone)..."
    git clone --depth=1 --branch "$KERNEL_BRANCH" "$KERNEL_REPO" "$KERNEL_SRC"
fi
KO_DEST="${SCRIPT_DIR}/app/src/main/jni/ko/dfroot-chopin.ko"

echo "=== [1/5] Installing dependencies ==="
sudo apt-get update -qq
sudo apt-get install -y -qq gcc-aarch64-linux-gnu bc libssl-dev openjdk-17-jdk-headless wget unzip

echo "=== [2/5] Preparing kernel source ==="
cd "$KERNEL_SRC"
if [ ! -f .config ]; then
    make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- chopin_user_defconfig
    make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- modules_prepare
else
    echo "Kernel already prepared, skipping."
fi

echo "=== [3/5] Building dfroot.ko ==="
cd "$LKM_DIR"
make KERNEL_SRC="$KERNEL_SRC" CROSS_COMPILE=aarch64-linux-gnu- ARCH=arm64
cp dfroot.ko "$KO_DEST"
echo "Built: $(ls -la dfroot.ko)"
file dfroot.ko

echo "=== [4/5] Setting up Android SDK ==="
export ANDROID_HOME="${ANDROID_HOME:-$HOME/android-sdk}"
if [ ! -d "$ANDROID_HOME/cmdline-tools" ]; then
    mkdir -p "$ANDROID_HOME"
    cd /tmp
    wget -q "https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip" -O cmdtools.zip
    unzip -q cmdtools.zip
    mkdir -p "$ANDROID_HOME/cmdline-tools"
    mv cmdline-tools "$ANDROID_HOME/cmdline-tools/latest"
    yes | "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --licenses > /dev/null 2>&1 || true
    "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" \
        "platform-tools" "platforms;android-35" "build-tools;35.0.0" "ndk;27.2.12479018" "cmake;3.22.1"
else
    echo "Android SDK already installed, skipping."
fi

echo "=== [5/5] Building APK ==="
cd "$SCRIPT_DIR"
echo "sdk.dir=$ANDROID_HOME" > local.properties
chmod +x gradlew
./gradlew assembleDebug

APK_PATH="app/build/outputs/apk/debug/app-debug.apk"
echo ""
echo "========================================="
echo " BUILD COMPLETE"
echo " APK: $SCRIPT_DIR/$APK_PATH"
echo " KO:  $KO_DEST"
echo "========================================="
ls -la "$APK_PATH"
