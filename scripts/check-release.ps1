[CmdletBinding()]
param(
    [switch]$Download,
    [string]$Manifest
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$backend = Join-Path $repo 'src-tauri'
$binaries = Join-Path $backend 'binaries'
$npm = Get-Content -Raw (Join-Path $repo 'package.json') | ConvertFrom-Json
$npmLock = Get-Content -Raw (Join-Path $repo 'package-lock.json') | ConvertFrom-Json -AsHashtable
$tauri = Get-Content -Raw (Join-Path $backend 'tauri.conf.json') | ConvertFrom-Json
$cargo = Get-Content -Raw (Join-Path $backend 'Cargo.toml')
$cargoVersion = [regex]::Match($cargo, '(?m)^version\s*=\s*"([^"]+)"').Groups[1].Value
$lock = Get-Content -Raw (Join-Path $backend 'Cargo.lock')
$cargoLockVersion = [regex]::Match($lock, '(?m)^name = "vlessok"\r?\nversion = "([^"]+)"').Groups[1].Value
$versions = @($npm.version, $npmLock.version, $npmLock.packages[''].version, $tauri.version, $cargoVersion, $cargoLockVersion)
if (!$cargoVersion -or @($versions | Select-Object -Unique).Count -ne 1) {
    throw "Versions differ across package.json, package-lock.json, tauri.conf.json, Cargo.toml and Cargo.lock ($versions)"
}

$resources = @(
    @{
        Name = 'sing-box.exe'
        Version = '1.13.11'
        Uri = 'https://github.com/SagerNet/sing-box/releases/download/v1.13.11/sing-box-1.13.11-windows-amd64.zip'
        ArchiveHash = '30ecceaebb659195aa67d0a9a398c75c42fb263e079f5499a5f1dcecfa138507'
        Entry = 'sing-box-1.13.11-windows-amd64/sing-box.exe'
        Hash = 'd8ef05b096347b1dc22b22d9b19808f7d20b518422b7e1bc3ff10afb64418470'
    }
    @{
        Name = 'xray.exe'
        Version = '26.10.21'
        Uri = 'https://github.com/XTLS/Xray-core/releases/download/v26.10.21/Xray-windows-64.zip'
        ArchiveHash = 'fc58c39ee2f2717b4c54d28d374362389e5319b20ae44aea76ea45a5243ec827'
        Entry = 'xray.exe'
        Hash = 'c77a00eb84fb93ae044c2d771a1cabcc033b81e487253fbc35b12df6879c1e15'
    }
    @{
        Name = 'wintun.dll'
        Version = '0.14.1'
        Uri = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
        ArchiveHash = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
        Entry = 'wintun/bin/amd64/wintun.dll'
        Hash = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
    }
)

function Test-Hash([string]$Path, [string]$Expected) {
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Expected) {
        throw "Unexpected SHA-256 for $Path"
    }
}

function Get-Resource($Resource, [string]$Destination) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Path]::GetTempFileName()
    $candidate = Join-Path $binaries ([guid]::NewGuid().ToString() + '.tmp')
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $Resource.Uri -OutFile $archive
        Test-Hash $archive $Resource.ArchiveHash
        $zip = [System.IO.Compression.ZipFile]::OpenRead($archive)
        try {
            $entry = $zip.GetEntry($Resource.Entry)
            if ($null -eq $entry) { throw "Missing $($Resource.Entry) in archive" }
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $candidate, $false)
        } finally {
            $zip.Dispose()
        }
        Test-Hash $candidate $Resource.Hash
        Move-Item -LiteralPath $candidate -Destination $Destination
    } finally {
        Remove-Item -LiteralPath $archive, $candidate -ErrorAction SilentlyContinue
    }
}

foreach ($resource in $resources) {
    $target = Join-Path $binaries $resource.Name
    if (!$tauri.bundle.resources.Contains("binaries/$($resource.Name)")) {
        throw "$($resource.Name) is missing from tauri.conf.json bundle resources"
    }
    if (!(Test-Path -LiteralPath $target -PathType Leaf)) {
        if (!$Download) { throw "Missing $target. Run check-release.ps1 -Download." }
        Get-Resource $resource $target
    }
    Test-Hash $target $resource.Hash
    if ($resource.Name -eq 'wintun.dll') {
        if ((Get-Item -LiteralPath $target).VersionInfo.ProductVersion -ne $resource.Version) {
            throw 'Unexpected Wintun version'
        }
    } else {
        $versionOutput = & $target version
        if ($LASTEXITCODE -ne 0 -or ($versionOutput -join ' ') -notmatch [regex]::Escape($resource.Version)) {
            throw "Unexpected version for $($resource.Name)"
        }
        if ($resource.Name -eq 'sing-box.exe' -and ($versionOutput -join ' ') -notmatch '\bwith_quic\b.*\bwith_clash_api\b') {
            throw 'sing-box build must include QUIC and Clash API'
        }
    }
}

if ($Manifest) {
    $commit = git -C $repo rev-parse HEAD
    if ($LASTEXITCODE -ne 0) { throw 'git rev-parse failed' }
    $changes = git --no-optional-locks -C $repo status --porcelain
    if ($LASTEXITCODE -ne 0) { throw 'git status failed' }
    [ordered]@{
        commit = $commit
        working_tree_dirty = [bool]$changes
        app_version = $cargoVersion
        target = 'x86_64-pc-windows-msvc'
        resources = @($resources | ForEach-Object {
            [ordered]@{ name = $_.Name; version = $_.Version; sha256 = $_.Hash }
        })
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $Manifest -Encoding utf8
}
Write-Output "Validated vlessok $cargoVersion and Windows x64 resources"
