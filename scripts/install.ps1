# Install the gripen command on Windows:
#
#   irm https://github.com/Someshwar-S-oss/gripen/releases/latest/download/install.ps1 | iex
#
# Set $env:GRIPEN_VERSION (e.g. v0.7.0) to pick a release instead of the latest.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$repo = 'Someshwar-S-oss/gripen'
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$file = "gripen-windows-$arch.exe"
$base = if ($env:GRIPEN_VERSION) { "https://github.com/$repo/releases/download/$env:GRIPEN_VERSION" } else { "https://github.com/$repo/releases/latest/download" }

$tmp = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
New-Item -ItemType Directory $tmp | Out-Null
try {
    Write-Host "Downloading $file"
    Invoke-WebRequest "$base/$file" -OutFile "$tmp\$file" -UseBasicParsing
    $sums = (Invoke-WebRequest "$base/SHA256SUMS" -UseBasicParsing).Content
    if ($sums -is [byte[]]) { $sums = [Text.Encoding]::UTF8.GetString($sums) }
    $want = ($sums -split "`n" | Where-Object { $_ -match "^([0-9a-f]{64})\s+\*?$([regex]::Escape($file))\s*$" } | ForEach-Object { $Matches[1] } | Select-Object -First 1)
    $got = (Get-FileHash "$tmp\$file" -Algorithm SHA256).Hash.ToLower()
    if (-not $want -or $want -ne $got) { throw "checksum mismatch for $file; not installing" }

    $dir = Join-Path $env:LOCALAPPDATA 'Programs\gripen'
    New-Item -ItemType Directory -Force $dir | Out-Null
    Move-Item -Force "$tmp\$file" "$dir\gripen.exe"
    Write-Host "Installed $(& "$dir\gripen.exe" version) to $dir\gripen.exe"

    $path = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($path -split ';') -notcontains $dir) {
        [Environment]::SetEnvironmentVariable('Path', ((@($path, $dir) | Where-Object { $_ }) -join ';'), 'User')
        $env:Path += ";$dir"
        Write-Host "Added $dir to your PATH (new terminals pick it up)."
    }
    Write-Host ''
    Write-Host 'Next, in your project folder:  gripen link'
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
