<#
.SYNOPSIS
    Clear cache and build directories from this Android/Gradle project.

.DESCRIPTION
    Opens an interactive menu when called without arguments, or cleans a single target
    directly when passed all, gradle, kotlin, cxx, or build.
#>
param(
    [ValidateSet("all", "gradle", "kotlin", "cxx", "build", "")]
    [string] $Target
)

# Relative paths cleaned by this script.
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

# Leave one column free on the right edge to prevent console auto-wrap flicker.
$LINE_MARGIN = 1
# Minimum rendered menu width even in very narrow terminal windows.
$MINIMUM_WIDTH = 40
# Cap displayed size column width so help descriptions remain visible.
$MAX_VALUE_WIDTH = 36

# Console palette for interactive menu and status messages.
$THEME_COLORS = @{
    accent             = "Cyan"
    muted              = "DarkGray"
    text               = "White"
    success            = "Green"
    failure            = "Red"
    warning            = "Yellow"
    selected           = "Black"
    selectedBackground = "White"
}


function startCleanup {
    <#
    Dispatch to direct target cleanup or the interactive menu.

    Parameters:
        Optional:
            - targetName (string): Target key from $CLEANUP_TARGETS, "all", or empty.
    #>
    param(
        [string] $targetName = ""
    )

    if ($targetName) {
        writeColorText "Cleaning..." $THEME_COLORS.accent
        Write-Host ""

        $cleanedCount = invokeTargetsCleanup $targetName
        Write-Host ""
        if ($cleanedCount -gt 0) {
            writeColorText "Done: cleaned $cleanedCount target(s)." $THEME_COLORS.success
        } else {
            writeColorText "Nothing to clean." $THEME_COLORS.warning
        }
        exit 0
    }

    if ([Console]::IsInputRedirected) {
        Write-Host "Usage: .\Cleanup.ps1 [all|gradle|kotlin|cxx|build]"
        exit 2
    }

    showCleanupMenu
}


function showCleanupMenu {
    <#
    Display the interactive cleanup menu loop, scanning each target once per refresh.
    #>
    $selectedIndex = 0
    $statusMessage = $null

    while ($true) {
        $menuRows = @()
        $totalBytes = 0L
        $totalFileCount = 0

        foreach ($eachKey in $CLEANUP_TARGETS.Keys) {
            $targetInfo = $CLEANUP_TARGETS[$eachKey]
            $targetStats = getTargetSize $targetInfo.Path
            $totalBytes += $targetStats.Size
            $totalFileCount += $targetStats.FileCount
            $menuRows += @{
                Key     = $eachKey
                Label   = $targetInfo.Title
                Value   = $targetStats.Display
                Help    = $targetInfo.Help
                Exists  = $targetStats.Exists
                Details = "$($targetInfo.Help)`nPath: $($targetInfo.Path)`nSize: $($targetStats.Display)"
                Hint    = "Up/Down Move   Enter Clean   Esc Quit"
            }
        }

        $totalDisplay = formatByteSize $totalBytes $totalFileCount
        $menuRows += @{
            Key     = "all"
            Label   = "Clean All"
            Value   = $totalDisplay
            Help    = "Remove every cache and build directory."
            Exists  = $totalFileCount -gt 0
            Details = "Removes all of the above in one go.`nTotal: $totalDisplay"
            Hint    = "Up/Down Move   Enter Clean All   Esc Quit"
        }

        $selection = selectCleanupItem `
            -title "Cleanup" `
            -subtitle (Get-Location).Path `
            -rows $menuRows `
            -status $statusMessage `
            -selectedIndex $selectedIndex
        $selectedIndex = $selection.Index

        if ($selection.Key -eq "Escape") {
            Clear-Host
            return
        }
        if ($selection.Key -ne "Enter") {
            continue
        }

        $chosenRow = $menuRows[$selectedIndex]
        if (-not $chosenRow.Exists) {
            $statusMessage = @{
                Text  = "Nothing to clean: $($chosenRow.Label) not found."
                Color = $THEME_COLORS.muted
            }
            continue
        }

        Clear-Host
        writeColorText "Cleaning..." $THEME_COLORS.accent
        Write-Host ""

        $cleanedCount = invokeTargetsCleanup $chosenRow.Key
        Write-Host ""
        if ($cleanedCount -gt 0) {
            $statusMessage = @{
                Text  = "Cleaned $cleanedCount target(s)."
                Color = $THEME_COLORS.success
            }
        } else {
            $statusMessage = @{
                Text  = "Nothing was cleaned."
                Color = $THEME_COLORS.warning
            }
        }
        writeColorText $statusMessage.Text $statusMessage.Color
        writeColorText "Any key Back   Esc Quit" $THEME_COLORS.muted
        $pressedKey = [Console]::ReadKey($true)
        if ($pressedKey.Key -eq "Escape") {
            Clear-Host
            return
        }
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


function selectCleanupItem {
    <#
    Render an interactive keyboard-driven menu and return the chosen row and key.

    Parameters:
        Mandatory:
            - title (string): Heading shown at the top of the menu.
            - subtitle (string): Secondary line (typically working directory path).
            - rows (object[]): Menu row hashtables.
            - status (hashtable): Optional status banner with Text and Color.
            - selectedIndex (int): Initially highlighted row index.
    Returns:
        hashtable: Selected row Index and Key ("Enter" or "Escape").
    #>
    param(
        [string] $title,
        [string] $subtitle,
        [object[]] $rows,
        [hashtable] $status,
        [int] $selectedIndex
    )

    $renderWidth = [Math]::Max($MINIMUM_WIDTH, $Host.UI.RawUI.WindowSize.Width - $LINE_MARGIN)
    $labelWidth = 0
    $valueWidth = 0
    foreach ($eachRow in $rows) {
        $labelWidth = [Math]::Max($labelWidth, $eachRow.Label.Length)
        $valueWidth = [Math]::Max($valueWidth, $eachRow.Value.Length)
    }
    $valueWidth = [Math]::Min($valueWidth, $MAX_VALUE_WIDTH)

    $isConsole = -not [Console]::IsOutputRedirected
    $originTop = 0
    if ($isConsole) {
        Clear-Host
        $originTop = [Console]::CursorTop
        [Console]::CursorVisible = $false
    }
    $previousHeight = 0

    try {
        while ($true) {
            $frameLines = [System.Collections.Generic.List[object]]::new()
            $frameLines.Add(@(@{ Text = $title; Color = $THEME_COLORS.accent }))
            if ($subtitle) {
                $displaySubtitle = $subtitle
                if ($displaySubtitle.Length -gt $renderWidth) {
                    $tailLength = $renderWidth - 3
                    $displaySubtitle = "..." + $displaySubtitle.Substring($displaySubtitle.Length - $tailLength)
                }
                $frameLines.Add(@(@{ Text = $displaySubtitle; Color = $THEME_COLORS.muted }))
            }
            $frameLines.Add(@())

            for ($rowIndex = 0; $rowIndex -lt $rows.Count; $rowIndex++) {
                $eachRow = $rows[$rowIndex]
                $marker = "  "
                if ($rowIndex -eq $selectedIndex) {
                    $marker = "> "
                }

                $valueText = $eachRow.Value
                if ($valueText.Length -gt $valueWidth) {
                    $valueText = $valueText.Substring(0, $valueWidth - 3) + "..."
                }
                $prefixText = $marker + $eachRow.Label.PadRight($labelWidth) + "  " + $valueText.PadRight($valueWidth)
                $helpText = "  " + $eachRow.Help

                if ($rowIndex -eq $selectedIndex) {
                    $combinedText = $prefixText + $helpText
                    if ($combinedText.Length -gt $renderWidth) {
                        $combinedText = $combinedText.Substring(0, $renderWidth - 3) + "..."
                    }
                    $combinedText = $combinedText.PadRight($renderWidth)
                    $frameLines.Add(@(@{
                        Text       = $combinedText
                        Color      = $THEME_COLORS.selected
                        Background = $THEME_COLORS.selectedBackground
                    }))
                } else {
                    $frameLines.Add(@(
                        @{ Text = $prefixText; Color = $THEME_COLORS.text },
                        @{ Text = $helpText; Color = $THEME_COLORS.muted }
                    ))
                }
            }

            $activeRow = $rows[$selectedIndex]
            if ($activeRow.Details) {
                $frameLines.Add(@())
                foreach ($eachDetailLine in ($activeRow.Details -split "`n")) {
                    $frameLines.Add(@(@{ Text = $eachDetailLine; Color = $THEME_COLORS.muted }))
                }
            }
            if ($status) {
                $frameLines.Add(@())
                $frameLines.Add(@(@{ Text = $status.Text; Color = $status.Color }))
            }
            $frameLines.Add(@())
            $frameLines.Add(@(@{ Text = $activeRow.Hint; Color = $THEME_COLORS.muted }))

            writeCleanupFrame `
                -lines $frameLines `
                -width $renderWidth `
                -originTop $originTop `
                -previousHeight $previousHeight
            $previousHeight = $frameLines.Count

            $pressedKey = [Console]::ReadKey($true)
            switch ($pressedKey.Key) {
                "UpArrow"   { $selectedIndex = ($selectedIndex + $rows.Count - 1) % $rows.Count }
                "DownArrow" { $selectedIndex = ($selectedIndex + 1) % $rows.Count }
                "Home"      { $selectedIndex = 0 }
                "End"       { $selectedIndex = $rows.Count - 1 }
            }
            if ($pressedKey.Key -in "Enter", "Escape") {
                return @{
                    Index = $selectedIndex
                    Key   = [string] $pressedKey.Key
                }
            }
        }
    } finally {
        if ($isConsole) {
            [Console]::CursorVisible = $true
        }
    }
}


function writeCleanupFrame {
    <#
    Draw one full frame of the interactive menu, overwriting in place when it fits.

    Parameters:
        Mandatory:
            - lines (object[]): Lines of colored text segments.
            - width (int): Maximum column width.
        Optional:
            - originTop (int): Console row where the menu starts.
            - previousHeight (int): Line count drawn by the previous frame.
        Default:
            - originTop: 0
            - previousHeight: 0
    #>
    param(
        [object[]] $lines,
        [int] $width,
        [int] $originTop = 0,
        [int] $previousHeight = 0
    )

    $isConsole = -not [Console]::IsOutputRedirected
    $isOverwriting = $isConsole -and ($lines.Count -lt [Console]::WindowHeight)
    if ($isOverwriting) {
        [Console]::SetCursorPosition(0, $originTop)
    } elseif ($isConsole) {
        Clear-Host
    }

    foreach ($eachLine in $lines) {
        $usedColumns = 0
        foreach ($eachPart in $eachLine) {
            $segmentText = $eachPart.Text
            $remainingColumns = $width - $usedColumns
            if ($segmentText.Length -gt $remainingColumns) {
                if ($remainingColumns -gt 3) {
                    $segmentText = $segmentText.Substring(0, $remainingColumns - 3) + "..."
                } else {
                    $segmentText = $segmentText.Substring(0, [Math]::Max(0, $remainingColumns))
                }
            }
            writeColorText $segmentText $eachPart.Color $eachPart.Background -noNewline
            $usedColumns += $segmentText.Length
        }
        if ($isConsole) {
            Write-Host (" " * [Math]::Max(0, $width - $usedColumns)) -NoNewline
        }
        Write-Host ""
    }

    if ($isOverwriting -and ($previousHeight -gt $lines.Count)) {
        for ($clearRow = $lines.Count; $clearRow -lt $previousHeight; $clearRow++) {
            Write-Host (" " * $width)
        }
        [Console]::SetCursorPosition(0, $originTop + $lines.Count)
    }
}


function writeColorText {
    <#
    Write styled text to the console host with optional foreground and background colors.

    Parameters:
        Mandatory:
            - text (string): Output text.
            - color (string): Foreground ConsoleColor name.
        Optional:
            - background (string): Background ConsoleColor name.
            - noNewline (switch): Omit the trailing newline when specified.
        Default:
            - background: ""
    #>
    param(
        [string] $text,
        [string] $color,
        [string] $background = "",
        [switch] $noNewline
    )

    $writeOptions = @{ NoNewline = $noNewline.IsPresent }
    if ($color -and ($color -ne "Default")) {
        $writeOptions.ForegroundColor = $color
    }
    if ($background -and ($background -ne "Default")) {
        $writeOptions.BackgroundColor = $background
    }
    Write-Host $text @writeOptions
}


startCleanup -targetName $Target
