# Standalone SHA-256-verified Windows installer for CrowdsourceCompute CLI (crowdsourcecompute/1.0).
# Requires ZERO Rust, ZERO Python, and NO Administrator privileges:
#   irm https://raw.githubusercontent.com/aiwatchdogsindia/crowdsourcecompute/main/scripts/install.ps1 | iex
$ErrorActionPreference = "Stop"

$Repo = if ($env:CSC_REPO) { $env:CSC_REPO } else { "aiwatchdogsindia/crowdsourcecompute" }
$Version = if ($env:CSC_VERSION) { $env:CSC_VERSION } else { "latest" }
$BinDir = if ($env:CSC_BIN_DIR) { $env:CSC_BIN_DIR } else { Join-Path $env:LOCALAPPDATA "crowdsourcecompute\bin" }

$Archive = "crowdsourcecompute-x86_64-pc-windows-msvc.zip"
if ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $CleanVer = $Version.TrimStart("v")
    $BaseUrl = "https://github.com/$Repo/releases/download/v$CleanVer"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("csc-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir "SHA256SUMS"

    Write-Host "Downloading $Archive ($Repo)..."
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS" -OutFile $SumsPath

    $Expected = $null
    foreach ($Line in Get-Content $SumsPath) {
        if ($Line -match "^([0-9a-fA-F]{64})\s+\*?$([Regex]::Escape($Archive))$") {
            $Expected = $Matches[1].ToLower()
            break
        }
    }
    if (-not $Expected) {
        throw "REFUSED: $Archive not found in SHA256SUMS; aborting unverified install."
    }

    $Got = (Get-FileHash -Algorithm SHA256 -Path $ArchivePath).Hash.ToLower()
    if ($Got -ne $Expected) {
        throw "REFUSED: SHA-256 mismatch (expected $Expected, got $Got); nothing installed."
    }

    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    Expand-Archive -Path $ArchivePath -DestinationPath $TmpDir -Force
    Copy-Item -Path (Join-Path $TmpDir "crowdsourcecompute.exe") -Destination (Join-Path $BinDir "crowdsourcecompute.exe") -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not ($UserPath -split ";" | Where-Object { $_ -eq $BinDir })) {
        [Environment]::SetEnvironmentVariable("Path", "$UserPath;$BinDir", "User")
        $env:Path = "$env:Path;$BinDir"
    }

    Write-Host "Installed crowdsourcecompute.exe to $BinDir (SHA-256 verified)."
    Write-Host "Next: crowdsourcecompute --help"
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TmpDir
}
