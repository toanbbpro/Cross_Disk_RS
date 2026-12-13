param(
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

$outDir = $PSScriptRoot

# 1. Generate multi-resolution Windows .ico (16, 32, 48, 256)
$sizes = @(16, 32, 48, 256)
$pngFrames = New-Object System.Collections.Generic.List[byte[]]

foreach ($sz in $sizes) {
    $bmp = New-Object System.Drawing.Bitmap($sz, $sz, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $pad = [float]($sz * 0.06)
    $dia = [float]($sz - 2 * $pad)

    $outerBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 34, 46, 66))
    $g.FillEllipse($outerBrush, $pad, $pad, $dia, $dia)

    $ringPad = [float]($sz * 0.16)
    $ringDia = [float]($sz - 2 * $ringPad)
    $ringBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 226, 98, 42))
    $g.FillEllipse($ringBrush, $ringPad, $ringPad, $ringDia, $ringDia)

    $innerPad = [float]($sz * 0.36)
    $innerDia = [float]($sz - 2 * $innerPad)
    $innerBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 24, 30, 42))
    $g.FillEllipse($innerBrush, $innerPad, $innerPad, $innerDia, $innerDia)

    $outerBrush.Dispose()
    $ringBrush.Dispose()
    $innerBrush.Dispose()
    $g.Dispose()

    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $pngFrames.Add($ms.ToArray())
    $ms.Dispose()
    $bmp.Dispose()
}

$icoPath = Join-Path $outDir "icon.ico"
$fs = [System.IO.File]::Open($icoPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
$bw = New-Object System.IO.BinaryWriter($fs)
# ICONDIR: Reserved(2)=0, Type(2)=1, Count(2)=4
$bw.Write([uint16]0)
$bw.Write([uint16]1)
$bw.Write([uint16]$sizes.Count)

$offset = 6 + (16 * $sizes.Count)
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]
    $png = $pngFrames[$i]
    $dim = if ($sz -ge 256) { [byte]0 } else { [byte]$sz }
    $bw.Write($dim)              # bWidth
    $bw.Write($dim)              # bHeight
    $bw.Write([byte]0)           # bColorCount
    $bw.Write([byte]0)           # bReserved
    $bw.Write([uint16]1)         # wPlanes
    $bw.Write([uint16]32)        # wBitCount
    $bw.Write([uint32]$png.Length)
    $bw.Write([uint32]$offset)
    $offset += $png.Length
}
foreach ($png in $pngFrames) {
    $bw.Write($png)
}
$bw.Flush()
$bw.Dispose()
$fs.Dispose()

# 2. Convert root LICENSE (GNU GPL v3.0) into clean RTF 1.5 for WixUI_InstallDir
$licPath = Join-Path $RepoRoot "LICENSE"
if (-not (Test-Path $licPath)) {
    throw "Missing root LICENSE file at $licPath"
}
$rawLic = [System.IO.File]::ReadAllText($licPath, [System.Text.Encoding]::UTF8) -replace "`r`n", "`n" -replace "`r", "`n"

function ConvertTo-RtfText([string]$s) {
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $s.ToCharArray()) {
        $code = [int][char]$ch
        if ($ch -eq '\') { [void]$sb.Append('\\') }
        elseif ($ch -eq '{') { [void]$sb.Append('\{') }
        elseif ($ch -eq '}') { [void]$sb.Append('\}') }
        elseif ($code -gt 127) { [void]$sb.Append("\u$code?") }
        else { [void]$sb.Append($ch) }
    }
    return $sb.ToString()
}

$paragraphs = $rawLic.Trim() -split "\n\n+"
$rtfSb = New-Object System.Text.StringBuilder
[void]$rtfSb.AppendLine('{\rtf1\ansi\ansicpg1252\deff0{\fonttbl{\f0\fswiss Segoe UI;}}\viewkind4\uc1\pard\f0\fs18 ')
foreach ($p in $paragraphs) {
    $joined = ($p -split "\n" | ForEach-Object { $_.Trim() }) -join " "
    $esc = ConvertTo-RtfText $joined
    [void]$rtfSb.Append($esc)
    [void]$rtfSb.AppendLine('\par\par')
}
[void]$rtfSb.Append('}')

$rtfPath = Join-Path $outDir "license.rtf"
[System.IO.File]::WriteAllText($rtfPath, $rtfSb.ToString(), [System.Text.Encoding]::ASCII)
Write-Output ("Generated icon.ico ({0} bytes) and license.rtf ({1} bytes)" -f (Get-Item $icoPath).Length, (Get-Item $rtfPath).Length)
