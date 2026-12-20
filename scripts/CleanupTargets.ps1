# Relative paths cleaned by Cleanup.ps1.
$CLEANUP_TARGETS = [ordered]@{
    gradle = @{
        Title = "Gradle Cache"
        Path  = ".gradle"
        Help  = "Gradle daemon logs, file hashes, execution history."
    }
    kotlin = @{
        Title = "Kotlin Cache"
        Path  = ".kotlin"
        Help  = "Kotlin compiler caches and sessions."
    }
    cxx    = @{
        Title = "NDK / CMake Cache"
        Path  = "app\.cxx"
        Help  = "Native build outputs: CMake replies, ninja logs."
    }
    build  = @{
        Title = "App Build Output"
        Path  = "app\build"
        Help  = "Compiled classes, merged resources, APKs, intermediates."
    }
}


function invokeTargetsCleanup {
    <#
    Remove either one named target or every target in $CLEANUP_TARGETS.

    Parameters:
        Mandatory:
            - targetKey (string): Key in $CLEANUP_TARGETS or "all".
    Returns:
        int: Number of directories removed.
    #>
    param(
        [string] $targetKey
    )

    $keysToClean = @($targetKey)
    if ($targetKey -eq "all") {
        $keysToClean = @($CLEANUP_TARGETS.Keys)
    }

    $cleanedCount = 0
    foreach ($eachKey in $keysToClean) {
        $targetInfo = $CLEANUP_TARGETS[$eachKey]
        try {
            if (removeTarget $targetInfo) {
                $cleanedCount++
            }
        } catch {
            writeColorText "  $($targetInfo.Title): failed - $_" $THEME_COLORS.failure
        }
    }

    return $cleanedCount
}


function removeTarget {
    <#
    Delete one target directory and print its reclaimed size.

    Parameters:
        Mandatory:
            - targetInfo (hashtable): Entry from $CLEANUP_TARGETS.
    Returns:
        bool: True if the directory existed and was deleted, false if absent.
    #>
    param(
        [hashtable] $targetInfo
    )

    $fullPath = Join-Path (Get-Location) $targetInfo.Path
    if (-not (Test-Path -LiteralPath $fullPath)) {
        writeColorText "  $($targetInfo.Title): not found, skipped." $THEME_COLORS.muted
        return $false
    }

    $targetStats = getTargetSize $targetInfo.Path
    Remove-Item -LiteralPath $fullPath -Recurse -Force -Confirm:$false -ErrorAction Stop
    writeColorText "  $($targetInfo.Title): removed ($($targetStats.Display))." $THEME_COLORS.success

    return $true
}


function getTargetSize {
    <#
    Measure the total byte size and file count under a project-relative directory.

    Parameters:
        Mandatory:
            - relativePath (string): Directory path relative to the workspace root.
    Returns:
        hashtable: Exists, Size (long), FileCount (int), and Display (string).
    #>
    param(
        [string] $relativePath
    )

    $fullPath = Join-Path (Get-Location) $relativePath
    if (-not (Test-Path -LiteralPath $fullPath)) {
        return @{
            Exists    = $false
            Size      = 0L
            FileCount = 0
            Display   = "not found"
        }
    }

    $childFiles = Get-ChildItem -LiteralPath $fullPath -Recurse -File -Force -ErrorAction SilentlyContinue
    $summary = $childFiles | Measure-Object -Property Length -Sum
    $fileCount = 0
    $byteCount = 0L
    if ($null -ne $summary) {
        $fileCount = [int] $summary.Count
        if ($null -ne $summary.Sum) {
            $byteCount = [long] $summary.Sum
        }
    }

    return @{
        Exists    = $true
        Size      = $byteCount
        FileCount = $fileCount
        Display   = formatByteSize $byteCount $fileCount
    }
}


function formatByteSize {
    <#
    Format a byte total and file count into a human-readable summary string.

    Parameters:
        Mandatory:
            - byteCount (long): Total size in bytes.
            - fileCount (int): Number of files counted.
    Returns:
        string: Formatted size and file count label.
    #>
    param(
        [long] $byteCount,
        [int] $fileCount
    )

    if ($byteCount -ge 1GB) {
        return "{0:0.0} GB, {1} files" -f ($byteCount / 1GB), $fileCount
    }
    if ($byteCount -ge 1MB) {
        return "{0:0.0} MB, {1} files" -f ($byteCount / 1MB), $fileCount
    }
    if ($byteCount -ge 1KB) {
        return "{0:0.0} KB, {1} files" -f ($byteCount / 1KB), $fileCount
    }

    return "$byteCount bytes, $fileCount files"
}
