# Draws the Sure Browser icon (a blue-to-teal rounded tile with a white shield and "S")
# and writes a multi-size PNG-compressed ICO file.
param(
    [string]$OutPath = (Join-Path $PSScriptRoot "..\src\SureBrowser\Assets\sure.ico")
)

Add-Type -AssemblyName System.Drawing

function New-RoundedPath([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $path.AddArc($x, $y, $d, $d, 180, 90)
    $path.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $path.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $path.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

function New-IconPng([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $pad = [float]($size * 0.05)
    $box = [float]($size - 2 * $pad)
    $radius = [float]($size * 0.23)
    $tile = New-RoundedPath $pad $pad $box $box $radius
    $rect = [System.Drawing.RectangleF]::new([float]$pad, [float]$pad, [float]$box, [float]$box)
    $brush = [System.Drawing.Drawing2D.LinearGradientBrush]::new($rect, [System.Drawing.Color]::FromArgb(255, 15, 108, 189), [System.Drawing.Color]::FromArgb(255, 32, 178, 166), [float]45.0)
    $g.FillPath($brush, $tile)

    # Soft highlight in the top-left corner
    $glowRect = [System.Drawing.RectangleF]::new([float](-$size * 0.15), [float](-$size * 0.25), [float]($size * 0.95), [float]($size * 0.95))
    $glow = New-Object System.Drawing.Drawing2D.GraphicsPath
    $glow.AddEllipse($glowRect)
    $glowBrush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(46, 255, 255, 255))
    $g.SetClip($tile)
    $g.FillPath($glowBrush, $glow)
    $g.ResetClip()

    # White shield outline
    $cx = [float]($size / 2.0)
    $top = [float]($size * 0.20)
    $w = [float]($size * 0.46)
    $h = [float]($size * 0.58)
    $shield = New-Object System.Drawing.Drawing2D.GraphicsPath
    $pts = [System.Drawing.PointF[]]@(
        [System.Drawing.PointF]::new($cx, $top),
        [System.Drawing.PointF]::new([float]($cx + $w * 0.5), [float]($top + $h * 0.16)),
        [System.Drawing.PointF]::new([float]($cx + $w * 0.5), [float]($top + $h * 0.52)),
        [System.Drawing.PointF]::new([float]($cx + $w * 0.30), [float]($top + $h * 0.80)),
        [System.Drawing.PointF]::new($cx, [float]($top + $h)),
        [System.Drawing.PointF]::new([float]($cx - $w * 0.30), [float]($top + $h * 0.80)),
        [System.Drawing.PointF]::new([float]($cx - $w * 0.5), [float]($top + $h * 0.52)),
        [System.Drawing.PointF]::new([float]($cx - $w * 0.5), [float]($top + $h * 0.16))
    )
    $shield.AddPolygon($pts)
    $shieldBrush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(38, 255, 255, 255))
    $g.FillPath($shieldBrush, $shield)
    $shieldWidth = [float][Math]::Max(1.4, $size * 0.035)
    $shieldPen = [System.Drawing.Pen]::new([System.Drawing.Color]::FromArgb(235, 255, 255, 255), $shieldWidth)
    $shieldPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $g.DrawPath($shieldPen, $shield)

    # Letter S
    $fontSize = [float]($size * 0.36)
    if ($fontSize -lt 5) { $fontSize = 5 }
    $font = [System.Drawing.Font]::new("Segoe UI", $fontSize, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
    $sf = New-Object System.Drawing.StringFormat
    $sf.Alignment = [System.Drawing.StringAlignment]::Center
    $sf.LineAlignment = [System.Drawing.StringAlignment]::Center
    $textRect = [System.Drawing.RectangleF]::new(0, [float]($size * 0.02), [float]$size, [float]$size)
    $white = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::White)
    $g.DrawString("S", $font, $white, $textRect, $sf)

    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $ms.ToArray()
    $ms.Dispose()
    $g.Dispose(); $bmp.Dispose(); $brush.Dispose(); $tile.Dispose(); $glow.Dispose(); $glowBrush.Dispose()
    $shield.Dispose(); $shieldBrush.Dispose(); $shieldPen.Dispose(); $font.Dispose(); $sf.Dispose(); $white.Dispose()
    return ,$bytes
}

$sizes = @(16, 24, 32, 48, 64, 128, 256)
$images = @()
foreach ($s in $sizes) { $images += ,(New-IconPng $s) }

$dir = Split-Path -Parent $OutPath
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }

$fs = [System.IO.File]::Create($OutPath)
$bw = New-Object System.IO.BinaryWriter $fs
$bw.Write([uint16]0)            # reserved
$bw.Write([uint16]1)            # type: icon
$bw.Write([uint16]$sizes.Count) # image count
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i]
    $len = $images[$i].Length
    $dim = [byte]0
    if ($s -lt 256) { $dim = [byte]$s }
    $bw.Write($dim)
    $bw.Write($dim)
    $bw.Write([byte]0)          # palette colors
    $bw.Write([byte]0)          # reserved
    $bw.Write([uint16]1)        # color planes
    $bw.Write([uint16]32)       # bits per pixel
    $bw.Write([uint32]$len)
    $bw.Write([uint32]$offset)
    $offset += $len
}
foreach ($img in $images) { $bw.Write($img) }
$bw.Flush(); $bw.Dispose(); $fs.Dispose()
Write-Output "Wrote $OutPath ($((Get-Item $OutPath).Length) bytes)"
