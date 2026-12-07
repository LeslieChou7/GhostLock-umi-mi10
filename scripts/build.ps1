# GhostLock-umi: 构建脚本 (Windows PowerShell)
#
# 用法:
#   .\scripts\build.ps1 -Clang "C:\Android\Sdk\ndk\<version>\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android29-clang.cmd"

param(
    [Parameter(Mandatory=$false)]
    [string]$Clang,

    [Parameter(Mandatory=$false)]
    [string]$Project = "umi"
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $ScriptDir

# 查找 clang
if (-not $Clang) {
    $ndkPaths = @(
        "$env:LOCALAPPDATA\Android\Sdk\ndk",
        "C:\Android\Sdk\ndk",
        "$env:ANDROID_NDK_HOME"
    )

    foreach ($ndkPath in $ndkPaths) {
        if (Test-Path $ndkPath) {
            $versions = Get-ChildItem $ndkPath -Directory | Sort-Object Name -Descending
            foreach ($ver in $versions) {
                $candidate = Join-Path $ver.FullName "toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android29-clang.cmd"
                if (Test-Path $candidate) {
                    $Clang = $candidate
                    break
                }
            }
        }
        if ($Clang) { break }
    }
}

if (-not $Clang -or -not (Test-Path $Clang)) {
    Write-Error "NDK clang not found. Pass -Clang <path> or install Android NDK."
    exit 1
}

Write-Host "=== GhostLock-umi Build ===" -ForegroundColor Cyan
Write-Host "Clang:   $Clang"
Write-Host "Project: $Project"
Write-Host "Dir:     $ProjectDir"
Write-Host ""

$srcDir = Join-Path $ProjectDir "src"
$targetDir = Join-Path $srcDir "targets\$Project"
$targetHeader = Join-Path $targetDir "target.h"

if (-not (Test-Path $targetHeader)) {
    Write-Error "Target header not found: $targetHeader"
    exit 1
}

# gl12.c is the self-contained exploit (no modular dependencies)
$sources = @(
    "core\gl12.c"
) | ForEach-Object { Join-Path $srcDir $_ }

$outDir = Join-Path $ProjectDir "build"
if (-not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Path $outDir | Out-Null
}

$outFile = Join-Path $outDir "gl12-$Project"

$flags = @(
    "-O2", "-g0", "-Wall", "-Wextra"
    "-Wno-unused-parameter", "-Wno-sign-compare", "-Wno-unused-function", "-Wno-unused-variable"
    "-fPIE", "-static"
    "-I$srcDir"
    "-pthread"
)

$cmdLine = "`"$Clang`" $($flags -join ' ') $($sources -join ' ') -o `"$outFile`""
Write-Host "Compiling..." -ForegroundColor Yellow
Invoke-Expression $cmdLine

if ($LASTEXITCODE -ne 0) {
    Write-Error "Compilation failed"
    exit 1
}

Write-Host ""
Write-Host "=== Build complete ===" -ForegroundColor Green
Get-Item $outFile | Format-Table Name, Length, LastWriteTime