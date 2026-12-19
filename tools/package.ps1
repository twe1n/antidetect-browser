# Портативная сборка: одна папка dist\antidetect, которую можно отдать клиенту.
# PowerShell 5+, без внешних зависимостей.
#   powershell -ExecutionPolicy Bypass -File tools\package.ps1
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $repo 'dist\antidetect'
# Берём cargo из PATH (rustup-шимы), иначе — из локального или пользовательского rustup.
$cargo = (Get-Command cargo.exe -ErrorAction SilentlyContinue).Source
if (-not $cargo) {
    $cands = @(
        (Join-Path $repo '.cargo\bin\cargo.exe'),
        (Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'),
        (Join-Path $repo '.rustup\toolchains\stable-x86_64-pc-windows-msvc\bin\cargo.exe'),
        (Join-Path $env:USERPROFILE '.rustup\toolchains\stable-x86_64-pc-windows-msvc\bin\cargo.exe')
    ) | Where-Object { Test-Path $_ }
    $cargo = $cands | Select-Object -First 1
}
if (-not $cargo) { throw 'cargo.exe не найден: установите Rust или задайте PATH' }
$cargoBin = Split-Path -Parent $cargo

function Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }

# 1. Сборка.
Step 'cargo build --release'
$env:Path = "$cargoBin;$env:Path"
& $cargo build --release --manifest-path (Join-Path $repo 'Cargo.toml')
if ($LASTEXITCODE -ne 0) { throw "cargo build failed: $LASTEXITCODE" }

# 2. Каталог и бинарник. CLI встроен в antidetect.exe (аргументы -> подкоманда).
Step "dist -> $dist"
if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
New-Item -ItemType Directory -Path $dist -Force | Out-Null

$src = Join-Path $repo 'target\release\antidetect.exe'
if (-not (Test-Path $src)) { throw "нет $src — сборка не дала antidetect.exe" }
Copy-Item $src (Join-Path $dist 'antidetect.exe')

# README без ссылок на docs/, которых в поставке нет (иначе битые картинки).
$readme = Join-Path $repo 'README.md'
(Get-Content $readme -Encoding UTF8 | Where-Object { $_ -notmatch '\]\(docs/' }) -join "`r`n" |
    Set-Content (Join-Path $dist 'README.md') -Encoding UTF8

# 3. Движок: готовый bin\chrome-win64, иначе распаковать bin\chrome-*.zip.
$engineDst = Join-Path $dist 'engine\chrome-win64'
New-Item -ItemType Directory -Path $engineDst -Force | Out-Null
$engineSrc = Join-Path $repo 'bin\chrome-win64'
if (Test-Path (Join-Path $engineSrc 'chrome.exe')) {
    Step 'движок: копирую bin\chrome-win64'
    Copy-Item (Join-Path $engineSrc '*') $engineDst -Recurse -Force
} else {
    $zip = Get-ChildItem (Join-Path $repo 'bin') -Filter 'chrome-*.zip' -File |
        Sort-Object Name -Descending | Select-Object -First 1
    if (-not $zip) { throw 'нет ни bin\chrome-win64, ни bin\chrome-*.zip' }
    Step "движок: распаковываю $($zip.Name)"
    Expand-Archive -Path $zip.FullName -DestinationPath $engineDst -Force
    # В zip корень обычно chrome-win64\, а нам нужен chrome.exe прямо в engineDst.
    $nested = Join-Path $engineDst 'chrome-win64'
    if (Test-Path (Join-Path $nested 'chrome.exe')) {
        Copy-Item (Join-Path $nested '*') $engineDst -Recurse -Force
        Remove-Item $nested -Recurse -Force
    }
}
if (-not (Test-Path (Join-Path $engineDst 'chrome.exe'))) {
    throw "движок не найден после копирования: $engineDst\chrome.exe"
}
# Мусор от случайного запуска Chrome из папки движка (профили, логи).
foreach ($junk in '.data', 'debug.log') {
    $p = Join-Path $engineDst $junk
    if (Test-Path $p) { Remove-Item $p -Recurse -Force }
}
# 3b. data\bin\chrome-win64 -> engine: иначе stage_engine скопирует движок
# ВНУТРЬ data и папка удвоится (460 МБ). Junction без админа, но его цель
# абсолютна и ломается при копировании папки клиенту — поэтому GUI пересоздаёт
# его при каждом запуске (init_packaged_env). Здесь делаем сразу, чтобы готовый
# dist работал от первого клика.
Step 'data\bin -> engine (junction)'
$dataBin = Join-Path $dist 'data\bin'
New-Item -ItemType Directory -Path $dataBin -Force | Out-Null
cmd /c mklink /J "`"$dataBin\chrome-win64`"" "`"$engineDst`"" | Out-Null
if (-not (Test-Path (Join-Path $dataBin 'chrome-win64\chrome.exe'))) {
    Write-Warning 'junction не создался — движок скопируется при первом запуске'
    Remove-Item $dataBin -Recurse -Force
}
$verFile = Join-Path $repo 'bin\chrome-version.txt'
if (Test-Path $verFile) { Copy-Item $verFile (Join-Path $dataBin 'chrome-version.txt') -Force }

# 4. Итог.
$files = Get-ChildItem $dist -Recurse -File
$mb = [math]::Round((($files | Measure-Object -Property Length -Sum).Sum / 1MB), 1)
Write-Host ("dist\antidetect: {0} файлов, {1} МБ" -f $files.Count, $mb) -ForegroundColor Green
