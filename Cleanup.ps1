<#
.SYNOPSIS
    Cleanup: clear cache and build files from this Android/Gradle project.

.DESCRIPTION
    Without arguments it opens an interactive menu: pick what to clean with the arrow
    keys, press Enter to clean it, Esc quits. With a target name it cleans that target
    directly, e.g. .\Cleanup.ps1 all.

.EXAMPLE
    .\Cleanup.ps1

.EXAMPLE
    .\Cleanup.ps1 all

.EXAMPLE
    .\Cleanup.ps1 gradle
#>
param(
    [ValidateSet("all", "gradle", "kotlin", "cxx", "build", "")]
    [string] $Target
)

$TARGETS = [ordered]@{
    gradle = @{
        Title   = "Gradle Cache"
        Path    = ".gradle"
        Help    = "Gradle daemon logs, file hashes, execution history."
    }
    kotlin = @{
        Title   = "Kotlin Cache"
        Path    = ".kotlin"
        Help    = "Kotlin compiler caches and sessions."
    }
    cxx    = @{
        Title   = "NDK / CMake Cache"
        Path    = "app\.cxx"
        Help    = "Native build outputs: CMake replies, ninja logs."
    }
    build  = @{
        Title   = "App Build Output"
        Path    = "app\build"
        Help    = "Compiled classes, merged resources, APKs, intermediates."
    }
}

$LINE_MARGIN = 1
$MINIMUM_WIDTH = 40

$Theme = @{
    accent             = "Cyan"
    muted              = "DarkGray"
    text               = "White"
    success            = "Green"
    failure            = "Red"
    warning            = "Yellow"
    selected           = "Black"
    selectedBackground = "White"
}


function Get-TargetSize {
    param([string] $RelativePath)

    $full = Join-Path (Get-Location) $RelativePath
    if (-not (Test-Path $full)) {
        return @{ Exists = $false; Size = 0; Files = 0; Display = "not found" }
    }
    $files = Get-ChildItem -Path $full -Recurse -File -Force -ErrorAction SilentlyContinue
    $count = ($files | Measure-Object).Count
    $bytes = ($files | Measure-Object -Property Length -Sum).Sum
    if (-not $bytes) { $bytes = 0 }

    if ($bytes -ge 1GB) {
        $display = "{0:0.0} GB, {1} files" -f ($bytes / 1GB), $count
    }
    elseif ($bytes -ge 1MB) {
        $display = "{0:0.0} MB, {1} files" -f ($bytes / 1MB), $count
    }
    elseif ($bytes -ge 1KB) {
        $display = "{0:0.0} KB, {1} files" -f ($bytes / 1KB), $count
    }
    else {
        $display = "$bytes bytes, $count files"
    }

    return @{ Exists = $true; Size = $bytes; Files = $count; Display = $display }
}


function Remove-Target {
    param([string] $Name, [hashtable] $Info)

    $full = Join-Path (Get-Location) $Info.Path
    if (-not (Test-Path $full)) {
        Write-ColorText "  $($Info.Title): not found, skipped." $Theme.muted
        return $false
    }
    $stats = Get-TargetSize $Info.Path
    Remove-Item -Path $full -Recurse -Force -Confirm:$false -ErrorAction Stop
    Write-ColorText "  $($Info.Title): removed ($($stats.Display))." $Theme.success
    return $true
}


function Show-CleanupMenu {
    $selected = 0
    $status = $null

    while ($true) {
        $rows = @()
        foreach ($key in $TARGETS.Keys) {
            $info = $TARGETS[$key]
            $stats = Get-TargetSize $info.Path
            $rows += @{
                Key     = $key
                Label   = $info.Title
                Value   = $stats.Display
                Help    = $info.Help
                Exists  = $stats.Exists
                Details = "$($info.Help)`nPath: $($info.Path)`nSize: $($stats.Display)"
                Hint    = "Up/Down Move   Enter Clean   Esc Quit"
            }
        }

        $totalBytes = 0
        $totalFiles = 0
        foreach ($key in $TARGETS.Keys) {
            $s = Get-TargetSize $TARGETS[$key].Path
            $totalBytes += $s.Size
            $totalFiles += $s.Files
        }
        if ($totalBytes -ge 1GB) {
            $totalDisplay = "{0:0.0} GB, {1} files" -f ($totalBytes / 1GB), $totalFiles
        }
        elseif ($totalBytes -ge 1MB) {
            $totalDisplay = "{0:0.0} MB, {1} files" -f ($totalBytes / 1MB), $totalFiles
        }
        else {
            $totalDisplay = "{0:0.0} KB, {1} files" -f ($totalBytes / 1KB), $totalFiles
        }

        $rows += @{
            Key     = "all"
            Label   = "Clean All"
            Value   = $totalDisplay
            Help    = "Remove every cache and build directory."
            Exists  = $totalFiles -gt 0
            Details = "Removes all of the above in one go.`nTotal: $totalDisplay"
            Hint    = "Up/Down Move   Enter Clean All   Esc Quit"
        }

        $pick = Select-CleanupItem -Title "Cleanup" -Subtitle (Get-Location).Path `
            -Rows $rows -Status $status -Selected $selected
        $selected = $pick.Index

        if ($pick.Key -eq "Escape") {
            Clear-Host
            return
        }
        if ($pick.Key -ne "Enter") {
            continue
        }

        $row = $rows[$selected]
        if (-not $row.Exists) {
            $status = @{ Text = "Nothing to clean: $($row.Label) not found."; Color = $Theme.muted }
            continue
        }

        Clear-Host
        Write-ColorText "Cleaning..." $Theme.accent
        Write-Host ""

        $cleaned = 0
        if ($row.Key -eq "all") {
            foreach ($key in $TARGETS.Keys) {
                try {
                    if (Remove-Target $key $TARGETS[$key]) { $cleaned++ }
                }
                catch {
                    Write-ColorText "  $($TARGETS[$key].Title): failed - $_" $Theme.failure
                }
            }
        }
        else {
            try {
                if (Remove-Target $row.Key $TARGETS[$row.Key]) { $cleaned++ }
            }
            catch {
                Write-ColorText "  $($row.Label): failed - $_" $Theme.failure
            }
        }

        Write-Host ""
        if ($cleaned -gt 0) {
            $status = @{ Text = "Cleaned $cleaned target(s)."; Color = $Theme.success }
        }
        else {
            $status = @{ Text = "Nothing was cleaned."; Color = $Theme.warning }
        }
        Write-ColorText $status.Text $status.Color
        Write-ColorText "Any key Back   Esc Quit" $Theme.muted
        $key = [Console]::ReadKey($true)
        if ($key.Key -eq "Escape") {
            Clear-Host
            return
        }
    }
}


function Select-CleanupItem {
    param(
        [string] $Title,
        [string] $Subtitle,
        [object[]] $Rows,
        [hashtable] $Status,
        [int] $Selected
    )

    $width = [Math]::Max($MINIMUM_WIDTH, $Host.UI.RawUI.WindowSize.Width - $LINE_MARGIN)
    $labelWidth = 0
    $valueWidth = 0
    foreach ($row in $Rows) {
        $labelWidth = [Math]::Max($labelWidth, $row.Label.Length)
        $valueWidth = [Math]::Max($valueWidth, $row.Value.Length)
    }
    $valueWidth = [Math]::Min($valueWidth, 36)

    $isConsole = -not [Console]::IsOutputRedirected
    $top = 0
    if ($isConsole) {
        Clear-Host
        $top = [Console]::CursorTop
        [Console]::CursorVisible = $false
    }
    $height = 0

    try {
        while ($true) {
            $lines = [System.Collections.Generic.List[object]]::new()
            $lines.Add(@(@{ Text = $Title; Color = $Theme.accent }))
            if ($Subtitle) {
                $sub = $Subtitle
                if ($sub.Length -gt $width) {
                    $sub = "..." + $sub.Substring($sub.Length - $width + 3)
                }
                $lines.Add(@(@{ Text = $sub; Color = $Theme.muted }))
            }
            $lines.Add(@())

            for ($i = 0; $i -lt $Rows.Count; $i++) {
                $row = $Rows[$i]
                $marker = "  "
                if ($i -eq $Selected) { $marker = "> " }

                $cells = $marker + $row.Label.PadRight($labelWidth)
                $val = $row.Value
                if ($val.Length -gt $valueWidth) {
                    $val = $val.Substring(0, $valueWidth - 3) + "..."
                }
                $cells += "  " + $val.PadRight($valueWidth)

                $help = "  " + $row.Help
                if ($i -eq $Selected) {
                    $text = ($cells + $help)
                    if ($text.Length -gt $width) { $text = $text.Substring(0, $width - 3) + "..." }
                    $text = $text.PadRight($width)
                    $lines.Add(@(@{ Text = $text; Color = $Theme.selected; Background = $Theme.selectedBackground }))
                }
                else {
                    $lines.Add(@(@{ Text = $cells; Color = $Theme.text }, @{ Text = $help; Color = $Theme.muted }))
                }
            }

            $row = $Rows[$Selected]
            if ($row.Details) {
                $lines.Add(@())
                foreach ($dl in $row.Details -split "`n") {
                    $lines.Add(@(@{ Text = $dl; Color = $Theme.muted }))
                }
            }
            if ($Status) {
                $lines.Add(@())
                $lines.Add(@(@{ Text = $Status.Text; Color = $Status.Color }))
            }
            $lines.Add(@())
            $lines.Add(@(@{ Text = $row.Hint; Color = $Theme.muted }))

            Write-CleanupFrame -Lines $lines -Width $width -Top $top -PreviousHeight $height
            $height = $lines.Count

            $pressed = [Console]::ReadKey($true)
            switch ($pressed.Key) {
                "UpArrow"   { $Selected = ($Selected + $Rows.Count - 1) % $Rows.Count }
                "DownArrow" { $Selected = ($Selected + 1) % $Rows.Count }
                "Home"      { $Selected = 0 }
                "End"       { $Selected = $Rows.Count - 1 }
            }
            if ($pressed.Key -in "Enter", "Escape") {
                return @{ Index = $Selected; Key = [string] $pressed.Key }
            }
        }
    }
    finally {
        if ($isConsole) {
            [Console]::CursorVisible = $true
        }
    }
}


function Write-CleanupFrame {
    param(
        [object[]] $Lines,
        [int] $Width,
        [int] $Top = 0,
        [int] $PreviousHeight = 0
    )

    $isConsole = -not [Console]::IsOutputRedirected
    $isOverwriting = $isConsole -and $Lines.Count -lt [Console]::WindowHeight
    if ($isOverwriting) {
        [Console]::SetCursorPosition(0, $Top)
    }
    elseif ($isConsole) {
        Clear-Host
    }

    foreach ($line in $Lines) {
        $used = 0
        foreach ($part in $line) {
            $text = $part.Text
            if ($text.Length -gt ($Width - $used)) {
                if (($Width - $used) -gt 3) {
                    $text = $text.Substring(0, $Width - $used - 3) + "..."
                }
                else {
                    $text = $text.Substring(0, [Math]::Max(0, $Width - $used))
                }
            }
            Write-ColorText $text $part.Color $part.Background -NoNewline
            $used += $text.Length
        }
        if ($isConsole) {
            Write-Host (" " * [Math]::Max(0, $Width - $used)) -NoNewline
        }
        Write-Host ""
    }

    if ($isOverwriting -and $PreviousHeight -gt $Lines.Count) {
        for ($i = $Lines.Count; $i -lt $PreviousHeight; $i++) {
            Write-Host (" " * $Width)
        }
        [Console]::SetCursorPosition(0, $Top + $Lines.Count)
    }
}


function Write-ColorText {
    param(
        [string] $Text,
        [string] $Color,
        [string] $Background = "",
        [switch] $NoNewline
    )

    $opts = @{ NoNewline = $NoNewline.IsPresent }
    if ($Color -and $Color -ne "Default") {
        $opts.ForegroundColor = $Color
    }
    if ($Background -and $Background -ne "Default") {
        $opts.BackgroundColor = $Background
    }
    Write-Host $Text @opts
}


# --- Direct mode (with argument) ---
if ($Target) {
    Write-ColorText "Cleaning..." $Theme.accent
    Write-Host ""

    $cleaned = 0
    if ($Target -eq "all") {
        foreach ($key in $TARGETS.Keys) {
            try {
                if (Remove-Target $key $TARGETS[$key]) { $cleaned++ }
            }
            catch {
                Write-ColorText "  $($TARGETS[$key].Title): failed - $_" $Theme.failure
            }
        }
    }
    else {
        try {
            if (Remove-Target $Target $TARGETS[$Target]) { $cleaned++ }
        }
        catch {
            Write-ColorText "  $($TARGETS[$Target].Title): failed - $_" $Theme.failure
        }
    }

    Write-Host ""
    if ($cleaned -gt 0) {
        Write-ColorText "Done: cleaned $cleaned target(s)." $Theme.success
    }
    else {
        Write-ColorText "Nothing to clean." $Theme.warning
    }
    exit 0
}

# --- Interactive menu ---
if ([Console]::IsInputRedirected) {
    Write-Host "Usage: .\Cleanup.ps1 [all|gradle|kotlin|cxx|build]"
    exit 2
}

Show-CleanupMenu
