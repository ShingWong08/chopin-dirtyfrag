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
