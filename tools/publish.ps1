# Publishes a release that the in-app updater (crates/core/src/app_updater.rs) can consume.
#   powershell -ExecutionPolicy Bypass -File tools\package.ps1
#   powershell -ExecutionPolicy Bypass -File tools\publish.ps1 -Notes "what changed" [-NotesFile file]
# Assets:
#   antidetect-<ver>-win64.zip   full portable folder for new installs (dist\antidetect)
#   antidetect-<ver>-update.zip  tiny archive the app downloads: exe + README + chrome-version marker
# GitHub computes the sha256 asset digest from the uploaded bytes; the app verifies against it.
param([string]$Notes = "", [string]$NotesFile = "", [switch]$NoFull)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$ver = (Select-String -Path (Join-Path $repo 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
$tag = "v$ver"
$rel = Join-Path $repo 'dist\release'
$work = Join-Path $repo 'dist\release\_update'
if (-not $Notes -and $NotesFile) { $Notes = Get-Content $NotesFile -Raw -Encoding UTF8 }
if (-not $Notes) { throw 'Pass -Notes "text" or -NotesFile path' }
$exe = Join-Path $repo 'target\release\antidetect.exe'
if (-not (Test-Path $exe)) { throw "missing $exe - run cargo build --release first" }
New-Item -ItemType Directory -Force -Path $rel | Out-Null
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $work 'data\bin') | Out-Null

# Update archive: exactly what app_updater stages (top-level antidetect.exe).
Copy-Item $exe (Join-Path $work 'antidetect.exe')
$readme = Join-Path $repo 'README.md'
(Get-Content $readme -Encoding UTF8 | Where-Object { $_ -notmatch '\]\(docs/' }) -join "`r`n" | Set-Content (Join-Path $work 'README.md') -Encoding UTF8
$verFile = Join-Path $repo 'bin\chrome-version.txt'
if (Test-Path $verFile) { Copy-Item $verFile (Join-Path $work 'data\bin\chrome-version.txt') -Force }

Add-Type -AssemblyName System.IO.Compression.FileSystem
$zipName = "antidetect-$ver-update.zip"
$zipPath = Join-Path $rel $zipName
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
[System.IO.Compression.ZipFile]::CreateFromDirectory($work, $zipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)
Remove-Item $work -Recurse -Force
$sha = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLower()
Write-Host "update archive: $zipName ($([math]::Round((Get-Item $zipPath).Length/1MB,2)) MB) sha256 $sha"
$assets = @("$zipPath#antidetect-$ver-update.zip")

if (-not $NoFull) {
    $portable = Join-Path $repo 'dist\antidetect'
    if (-not (Test-Path (Join-Path $portable 'engine\chrome-win64\chrome.exe'))) { throw "no portable folder at $portable - run tools\package.ps1 first" }
    $fullName = "antidetect-$ver-win64.zip"
    $fullPath = Join-Path $rel $fullName
    if (Test-Path $fullPath) { Remove-Item $fullPath -Force }
    Write-Host "packing $fullPath ..."
    [System.IO.Compression.ZipFile]::CreateFromDirectory($portable, $fullPath, [System.IO.Compression.CompressionLevel]::Fastest, $false)
    $assets += "$fullPath#$fullName"
}

$notesPath = Join-Path $rel 'notes.tmp'
$fullNotes = "$Notes`n`nUpdate archive sha256 ($zipName): $sha`n"
Set-Content -Path $notesPath -Value $fullNotes -Encoding UTF8
$ErrorActionPreference = 'Continue'
gh release view $tag -R twe1n/rustyfox-anty 2>$null | Out-Null
$exists = ($LASTEXITCODE -eq 0)
$ErrorActionPreference = 'Stop'
if ($exists) {
    Write-Host "release $tag exists, uploading assets..."
    gh release upload $tag @assets -R twe1n/rustyfox-anty --clobber
} else {
    gh release create $tag @assets -R twe1n/rustyfox-anty --title "Rustyfox Anty $ver" --notes-file $notesPath --latest
}
if ($LASTEXITCODE -ne 0) { throw "gh release failed: $LASTEXITCODE" }
gh release view $tag -R twe1n/rustyfox-anty --json tagName,assets | ConvertFrom-Json | ForEach-Object { $_.tagName; $_.assets | ForEach-Object { "  " + $_.name + "  " + $_.size + "  " + $_.digest } }
Remove-Item $notesPath -Force -ErrorAction SilentlyContinue
