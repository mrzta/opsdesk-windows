# Generates the MSIX/Store logo set into src/OpsDesk.App/Assets and listing icons into packaging/store-listing.
# Re-run after changing the design; commit the PNGs.
Add-Type -AssemblyName System.Drawing
$root = Split-Path -Parent $PSScriptRoot
$assets = Join-Path $root 'src\OpsDesk.App\Assets'
$listing = Join-Path $root 'packaging\store-listing'
New-Item -ItemType Directory -Force $assets, $listing | Out-Null

function New-Logo([int]$w, [int]$h, [string]$path, [bool]$wide) {
    $bmp = New-Object System.Drawing.Bitmap $w, $h
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'; $g.TextRenderingHint = 'AntiAliasGridFit'; $g.Clear([System.Drawing.Color]::Transparent)

    $size = [Math]::Min($w, $h)
    $pad = $size * 0.08
    $rect = New-Object System.Drawing.RectangleF ($pad), ($pad), ($w - 2 * $pad), ($h - 2 * $pad)
    if (-not $wide) { $rect = New-Object System.Drawing.RectangleF ($pad), ($pad), ($size - 2 * $pad), ($size - 2 * $pad); $rect.X = ($w - $rect.Width) / 2 }
    else { $rect = New-Object System.Drawing.RectangleF (($w - ($h - 2 * $pad)) / 2), $pad, ($h - 2 * $pad), ($h - 2 * $pad) }

    $r = $rect.Width * 0.22
    $gp = New-Object System.Drawing.Drawing2D.GraphicsPath
    $gp.AddArc($rect.X, $rect.Y, $r, $r, 180, 90); $gp.AddArc($rect.Right - $r, $rect.Y, $r, $r, 270, 90)
    $gp.AddArc($rect.Right - $r, $rect.Bottom - $r, $r, $r, 0, 90); $gp.AddArc($rect.X, $rect.Bottom - $r, $r, $r, 90, 90); $gp.CloseFigure()
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, ([System.Drawing.Color]::FromArgb(255, 15, 23, 42)), ([System.Drawing.Color]::FromArgb(255, 30, 64, 120)), 55
    $g.FillPath($brush, $gp)

    # ">_" terminal prompt
    $pw = [Math]::Max(2, $rect.Width * 0.085)
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 74, 222, 128)), $pw
    $pen.StartCap = 'Round'; $pen.EndCap = 'Round'; $pen.LineJoin = 'Round'
    $cx = $rect.X + $rect.Width / 2 - 0.06 * $rect.Width; $cy = $rect.Y + $rect.Height / 2; $u = $rect.Width
    $g.DrawLines($pen, [System.Drawing.PointF[]]@((New-Object System.Drawing.PointF ($cx - 0.22 * $u), ($cy - 0.17 * $u)), (New-Object System.Drawing.PointF ($cx - 0.02 * $u), $cy), (New-Object System.Drawing.PointF ($cx - 0.22 * $u), ($cy + 0.17 * $u))))
    $pen2 = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 226, 232, 240)), $pw
    $pen2.StartCap = 'Round'; $pen2.EndCap = 'Round'
    $g.DrawLine($pen2, [single]($cx + 0.02 * $u), [single]($cy + 0.2 * $u), [single]($cx + 0.34 * $u), [single]($cy + 0.2 * $u))

    # "OD" sits directly above the underscore (skipped at tiny sizes where it would be an unreadable smudge)
    if ($u -ge 40) {
        $font = New-Object System.Drawing.Font 'Segoe UI', ([single](0.2 * $u)), ([System.Drawing.FontStyle]::Bold), ([System.Drawing.GraphicsUnit]::Pixel)
        $fmt = New-Object System.Drawing.StringFormat
        $fmt.Alignment = 'Center'; $fmt.LineAlignment = 'Far'; $fmt.FormatFlags = [System.Drawing.StringFormatFlags]::NoWrap
        $tr = New-Object System.Drawing.RectangleF ($cx - 0.01 * $u), ($cy - 0.2 * $u), (0.4 * $u), (0.35 * $u)
        $g.DrawString('OD', $font, [System.Drawing.Brushes]::White, $tr, $fmt)
    }

    $g.Dispose(); $bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
}

# name, base width, base height, wide design
$set = @(
    @('Square44x44Logo', 44, 44, $false), @('Square150x150Logo', 150, 150, $false),
    @('Wide310x150Logo', 310, 150, $true), @('SplashScreen', 620, 300, $true), @('StoreLogo', 50, 50, $false))
foreach ($s in $set) {
    foreach ($scale in 100, 200, 400) {
        $name = if ($scale -eq 100) { "$($s[0]).scale-100.png" } else { "$($s[0]).scale-$scale.png" }
        New-Logo ([int]($s[1] * $scale / 100)) ([int]($s[2] * $scale / 100)) (Join-Path $assets $name) $s[3]
    }
}

foreach ($t in 16, 24, 32, 48, 256) { New-Logo $t $t (Join-Path $assets "Square44x44Logo.targetsize-$t.png") $false; New-Logo $t $t (Join-Path $assets "Square44x44Logo.targetsize-${t}_altform-unplated.png") $false }
New-Logo 300 300 (Join-Path $listing 'store-icon-300.png') $false
New-Logo 1080 1080 (Join-Path $listing 'store-icon-1080.png') $false
Write-Host "Assets written to $assets and $listing"
