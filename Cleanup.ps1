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

. (Join-Path $PSScriptRoot "scripts\ConsoleMenu.ps1")
. (Join-Path $PSScriptRoot "scripts\CleanupTargets.ps1")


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


startCleanup -targetName $Target
