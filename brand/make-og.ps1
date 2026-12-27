Add-Type -AssemblyName System.Drawing
$root = 'C:\Projects\parasiite'
$W = 1200; $H = 630
$bmp = New-Object System.Drawing.Bitmap($W, $H)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
$g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
$g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality

function C([string]$hex) { return [System.Drawing.ColorTranslator]::FromHtml($hex) }
function MakeBrush([string]$hex) { return New-Object System.Drawing.SolidBrush((C $hex)) }
function RoundRect([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
  $p = New-Object System.Drawing.Drawing2D.GraphicsPath
  $d = $r * 2
  $p.AddArc($x, $y, $d, $d, 180, 90)
  $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
  $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
  $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
  $p.CloseFigure()
  return $p
}

# background gradient
$rect = New-Object System.Drawing.Rectangle(0, 0, $W, $H)
$bg = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect, (C '#0a0d12'), (C '#111b28'), 35.0)
$g.FillRectangle($bg, $rect)

# soft glows
$glow1 = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(26, 94, 230, 168))
$g.FillEllipse($glow1, -160, 380, 520, 520)
$glow2 = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(22, 108, 182, 255))
$g.FillEllipse($glow2, 760, -220, 620, 620)

# subtle grid dots
$dot = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(22, 255, 255, 255))
for ($yy = 24; $yy -lt $H; $yy += 34) { for ($xx = 24; $xx -lt $W; $xx += 34) { $g.FillEllipse($dot, $xx, $yy, 2, 2) } }

# logo + wordmark
$logo = [System.Drawing.Image]::FromFile((Join-Path $root 'docs\logo.png'))
$g.DrawImage($logo, (New-Object System.Drawing.Rectangle(60, 48, 68, 68)))
$logo.Dispose()
$fWord = New-Object System.Drawing.Font('Segoe UI', 25, [System.Drawing.FontStyle]::Bold)
$g.DrawString('PARASIITE', $fWord, (MakeBrush '#ffffff'), 142, 62)

# headline
$fH1 = New-Object System.Drawing.Font('Segoe UI', 35, [System.Drawing.FontStyle]::Bold)
$g.DrawString("Find what's exposed.", $fH1, (MakeBrush '#ffffff'), 58, 172)
$g.DrawString("Prove it's exploitable.", $fH1, (MakeBrush '#8d9aad'), 58, 232)

# sub
$fSub = New-Object System.Drawing.Font('Segoe UI', 19, [System.Drawing.FontStyle]::Regular)
$g.DrawString('Self-hosted offensive security console', $fSub, (MakeBrush '#c6cfdb'), 60, 320)
$fChips = New-Object System.Drawing.Font('Segoe UI', 14.5, [System.Drawing.FontStyle]::Bold)
$g.DrawString('25 certified connectors   ·   34 exploit modules   ·   free', $fChips, (MakeBrush '#6fd8ab'), 60, 360)

# command box
$box = RoundRect 60 422 560 52 12
$g.FillPath((MakeBrush '#0e141b'), $box)
$pen = New-Object System.Drawing.Pen((C '#27364a'), 1.5)
$g.DrawPath($pen, $box)
$fP = New-Object System.Drawing.Font('Consolas', 13, [System.Drawing.FontStyle]::Bold)
$g.DrawString('$', $fP, (MakeBrush '#6fd8ab'), 78, 438)
$fCmd = New-Object System.Drawing.Font('Consolas', 11, [System.Drawing.FontStyle]::Regular)
$g.DrawString('curl -fsSL .../releases/latest/download/install.sh | sudo bash', $fCmd, (MakeBrush '#e6edf5'), 98, 440)

# urls
$fUrl = New-Object System.Drawing.Font('Consolas', 12, [System.Drawing.FontStyle]::Regular)
$g.DrawString('sk1tzwzd.github.io/parasiite   ·   github.com/sk1tzwzd/parasiite', $fUrl, (MakeBrush '#8d9aad'), 62, 520)

# screenshot card on the right
$shot = [System.Drawing.Image]::FromFile((Join-Path $root 'docs\shots\dashboard.png'))
$sx = 648; $sy = 102; $sw = 512; $sh = 384
$card = RoundRect ($sx - 2) ($sy - 2) ($sw + 4) ($sh + 4) 18
$g.FillPath((MakeBrush '#1c2836'), $card)
$clip = RoundRect $sx $sy $sw $sh 16
$state = $g.Save()
$g.SetClip($clip)
$g.DrawImage($shot, (New-Object System.Drawing.Rectangle($sx, $sy, $sw, $sh)))
$g.Restore($state)
$shot.Dispose()
$pen2 = New-Object System.Drawing.Pen((C '#2c3d52'), 1.5)
$g.DrawPath($pen2, $clip)

# soft shadow behind card: redraw subtle border only (already), done
$outPath = Join-Path $root 'docs\og.png'
$bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
"wrote $outPath"
