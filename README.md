<div align="center">

# DirtyFrag

A temporary root app for POCO X3 GT (`chopin`, MediaTek `mt6893`, kernel `4.14.186`), with a built-in UID-gated `su` broker. Access resets on reboot and makes no permanent changes to device partitions.

**English** · [繁體中文](README_zh_Hant.md)

</div>

## Download

Automated debug APKs are published to [GitHub Releases](https://github.com/ShingWong08/chopin-dirtyfrag/releases) on every push to `main`.

| Requirement | Notes |
| --- | --- |
| Device | POCO X3 GT (`chopin`, `mt6893`) |
| Kernel | Linux `4.14.186` |
| Architecture | ARM64 (`arm64-v8a`) |
| Android | Android 9+ (API 28+, `targetSdk = 35`) |

## Usage

Install the APK with `adb install -r app-debug.apk`, open **Status** and tap **Root this device**, then switch to **Superuser** to grant `su` to apps or enable **Allow ADB shell** (`uid 2000`). Access resets on reboot; back up important data before testing.

### Screens

| Screen | What it does |
| --- | --- |
| Status | Start or stop a session and view device info (model, Android version, kernel, security patch, SELinux, bootloader). |
| Superuser | Manage per-app `su` grants and the ADB shell toggle (`uid 2000`). Verified against `/data/system/packages.list` on every connection. |
| Settings | Select the built-in broker or optional `KernelSU` / `APatch` handoff, plus Soft reboot, Disable modules, and Direct Boot-aware Autorun on boot. |
| Log | View live output and export it to `Downloads/dirtyfrag_<timestamp>.log`. |

### Built-in `su`

```sh
su -v
su --mount-master -c id
su -c 'echo err >&2' >/dev/null
```

Accepted flags: `-c` / `--command`, `--mount-master` / `-mm` / `-M`, `-s` / `--shell`, `-v` / `--version`, `-V`, `-h` / `--help`, and target user `0` / `root`. `dirtyfragd` runs commands in PID 1's mount namespace and separates `stdin`, `stdout`, and `stderr` over a framed socket protocol. Diagnostic logs are written to `/data/local/tmp/dirtyfrag-rootd.log`.

### Material Files

Stock Material Files uses cross-context Binder handoff that can time out with this broker. Use the companion fork [ShingWong08/MaterialFiles](https://github.com/ShingWong08/MaterialFiles), which communicates over `su` stdin/stdout pipes.

## Build from source

Requires JDK 17 or 21 (Gradle `8.12`; CI uses Temurin JDK 21 — JDK 25 is unsupported by Gradle `8.12`) and Android SDK packages `platforms;android-35`, `cmake;3.22.1`, and `ndk;27.0.12077973`. Set `ANDROID_HOME` or add `sdk.dir` to `local.properties`.

```powershell
git clone https://github.com/ShingWong08/chopin-dirtyfrag.git
cd chopin-dirtyfrag
.\gradlew.bat assembleDebug
```

On Linux and macOS, run `./gradlew assembleDebug`.

| Task | Output |
| --- | --- |
| `assembleDebug` | `app/build/outputs/apk/debug/app-debug.apk` |
| `assembleRelease` | `app/build/outputs/apk/release/app-release.apk` |

Run `.\Cleanup.ps1` for an interactive cache cleanup menu, or `.\Cleanup.ps1 all` (also accepts `gradle`, `kotlin`, `cxx`, `build`).

## Project structure

```text
chopin-dirtyfrag/
├── .github/workflows/build.yml                        # Builds debug APK and creates GitHub Releases on push to main
├── app/
│   ├── build.gradle.kts
│   ├── proguard-rules.pro
│   └── src/main/
│       ├── AndroidManifest.xml
│       ├── java/dev/shingwong08/dirtyfrag/chopin/
│       │   ├── MainActivity.kt                        # Bottom-nav host for the four screens
│       │   ├── data/                                  # Device info, app list, preferences, allowlist, SU manager options
│       │   ├── exploit/                               # Session runner, binary staging, and status verification
│       │   ├── log/                                   # Log formatting and export to Downloads
│       │   ├── receiver/                              # Direct Boot-aware boot receiver
│       │   └── screen/                                # Status, Superuser, Settings, and Log UI controllers
│       ├── jni/
│       │   ├── CMakeLists.txt
│       │   ├── bootstrap/                             # Startup helper and preference reader
│       │   ├── common/                                # Shared paths and framed su protocol
│       │   ├── exploit/                               # Native runtime helper sources
│       │   ├── ko/dfroot-chopin.ko                    # Prebuilt kernel module for chopin 4.14.186
│       │   ├── rootd/                                 # UID-gated su broker daemon (dirtyfragd)
│       │   └── su/                                    # CLI su client and framed I/O relay
│       └── res/                                       # Layouts, drawables, fonts, and EN / zh-TW / zh-CN strings
├── lkm/                                               # Kernel module source and Makefile
├── scripts/                                           # PowerShell helpers for Cleanup.ps1
├── Cleanup.ps1                                        # Clears Gradle, Kotlin, CMake, and app build outputs
├── build.gradle.kts
├── settings.gradle.kts
├── gradle.properties
├── gradlew / gradlew.bat
├── README.md
├── README_zh_Hant.md
└── CLAUDE.md                                          # Notes for AI coding agents
```

## License

Native components are licensed under `GPL-2.0-only`, as declared in their `SPDX-License-Identifier` source headers. Provided as-is without warranty.
