<div align="center">

# DirtyFrag

專為 POCO X3 GT（`chopin`、MediaTek `mt6893`、核心 `4.14.186`）設計的臨時 Root 應用程式，內建以 UID 驗證的 `su` 服務。權限在重新開機後重置，不會對裝置分區造成永久更改。

[English](README.md) · **繁體中文**

</div>

## 下載

每次推送至 `main` 分支時，GitHub Actions 會自動將除錯版 APK 發佈到 [GitHub Releases](https://github.com/ShingWong08/chopin-dirtyfrag/releases)。

| 需求 | 說明 |
| --- | --- |
| 裝置 | POCO X3 GT（`chopin`，`mt6893`） |
| 核心 | Linux `4.14.186` |
| 架構 | ARM64（`arm64-v8a`） |
| Android | Android 9+（API 28+，`targetSdk = 35`） |

## 使用方式

使用 `adb install -r app-debug.apk` 安裝 APK，開啟「狀態」分頁並點按「取得 Root 權限」，再到「超級使用者」分頁允許指定 App 使用 `su` 或開啟「允許 ADB shell」（`uid 2000`）。權限會在重新開機後消失，測試前請先備份重要資料。

### 頁面

| 頁面 | 功能 |
| --- | --- |
| 狀態 | 啟動或停止工作階段，並檢視裝置資訊（型號、Android 版本、核心版本、安全性修補程式、SELinux、Bootloader）。 |
| 超級使用者 | 管理個別 App 的 `su` 權限與 ADB shell 開關（`uid 2000`）；每次連線皆會向 `/data/system/packages.list` 驗證。 |
| 設定 | 選擇內建服務或可選的 `KernelSU`／`APatch` 整合，以及軟重啟、停用模組與支援 Direct Boot 的開機自啟。 |
| 日誌 | 檢視即時輸出，並匯出至 `Downloads/dirtyfrag_<timestamp>.log`。 |

### 內建 `su`

```sh
su -v
su --mount-master -c id
su -c 'echo err >&2' >/dev/null
```

支援參數：`-c`／`--command`、`--mount-master`／`-mm`／`-M`、`-s`／`--shell`、`-v`／`--version`、`-V`、`-h`／`--help`，以及目標使用者 `0`／`root`。`dirtyfragd` 會在 PID 1 的掛載命名空間中執行指令，並透過具框架的 socket 協定分離 `stdin`、`stdout` 與 `stderr`。診斷日誌位於 `/data/local/tmp/dirtyfrag-rootd.log`。

### Material Files

原版 Material Files 使用跨環境 Binder 交接，在此服務下容易逾時。建議改用透過 `su` 標準輸入輸出管線通訊的分支 [ShingWong08/MaterialFiles](https://github.com/ShingWong08/MaterialFiles)。

## 從原始碼建置

需要 JDK 17 或 21（Gradle `8.12`；CI 使用 Temurin JDK 21，Gradle `8.12` 不支援 JDK 25），以及 Android SDK 套件 `platforms;android-35`、`cmake;3.22.1` 與 `ndk;27.0.12077973`。請設定 `ANDROID_HOME`，或在 `local.properties` 中指定 `sdk.dir`。

```powershell
git clone https://github.com/ShingWong08/chopin-dirtyfrag.git
cd chopin-dirtyfrag
.\gradlew.bat assembleDebug
```

在 Linux 與 macOS 上請執行 `./gradlew assembleDebug`。

| 任務 | 輸出檔案 |
| --- | --- |
| `assembleDebug` | `app/build/outputs/apk/debug/app-debug.apk` |
| `assembleRelease` | `app/build/outputs/apk/release/app-release.apk` |

執行 `.\Cleanup.ps1` 可開啟互動式快取清理選單，或執行 `.\Cleanup.ps1 all`（亦可指定 `gradle`、`kotlin`、`cxx`、`build`）。

## 專案結構

```text
chopin-dirtyfrag/
├── .github/workflows/build.yml                        # 推送至 main 時自動建置除錯版 APK 並發佈 Release
├── app/
│   ├── build.gradle.kts
│   ├── proguard-rules.pro
│   └── src/main/
│       ├── AndroidManifest.xml
│       ├── java/dev/shingwong08/dirtyfrag/chopin/
│       │   ├── MainActivity.kt                        # 四個頁面的底部導覽容器
│       │   ├── data/                                  # 裝置資訊、App 清單、偏好設定、允許清單與管理器選項
│       │   ├── exploit/                               # 工作階段執行、執行檔部署與狀態驗證
│       │   ├── log/                                   # 日誌格式化與匯出至 Downloads
│       │   ├── receiver/                              # 支援 Direct Boot 的開機廣播接收器
│       │   └── screen/                                # 狀態、超級使用者、設定與日誌頁面控制器
│       ├── jni/
│       │   ├── CMakeLists.txt
│       │   ├── bootstrap/                             # 啟動輔助程式與偏好設定讀取
│       │   ├── common/                                # 共用路徑與具框架的 su 協定
│       │   ├── exploit/                               # 原生執行時期輔助程式原始碼
│       │   ├── ko/dfroot-chopin.ko                    # chopin 4.14.186 預編譯核心模組
│       │   ├── rootd/                                 # 以 UID 驗證的 su 服務程式（dirtyfragd）
│       │   └── su/                                    # su 命令列用戶端與具框架 I/O 轉發
│       └── res/                                       # 版面配置、圖示、字型與英文／繁中／簡中字串
├── lkm/                                               # 核心模組原始碼與 Makefile
├── scripts/                                           # Cleanup.ps1 使用的 PowerShell 輔助腳本
├── Cleanup.ps1                                        # 清除 Gradle、Kotlin、CMake 與建置輸出
├── build.gradle.kts
├── settings.gradle.kts
├── gradle.properties
├── gradlew / gradlew.bat
├── README.md
├── README_zh_Hant.md
└── CLAUDE.md                                          # 給 AI 程式設計代理的專案說明
```

## 授權

原生元件依原始碼檔頭的 `SPDX-License-Identifier` 標示，採用 `GPL-2.0-only` 授權。本專案以「現狀」提供，不附帶任何擔保。
