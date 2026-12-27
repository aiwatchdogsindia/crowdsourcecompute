# Standalone SHA-256-verified Windows installer for CrowdsourceCompute CLI (crowdsourcecompute/1.0).
# Requires ZERO Rust, ZERO Python, and NO Administrator privileges:
#   irm https://raw.githubusercontent.com/aiwatchdogsindia/crowdsourcecompute/main/scripts/install.ps1 | iex
$ErrorActionPreference = "Stop"

# Enforce TLS 1.2+ (fixes Windows PowerShell 5.1 defaults where TLS 1.0/1.1 fail on GitHub).
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

function Download-HttpsOnly {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [int]$MaxRedirects = 5
    )
    $CurrentUri = [System.Uri]$Url
    for ($Hop = 0; $Hop -le $MaxRedirects; $Hop++) {
        if ($CurrentUri.Scheme -ne "https") {
            throw "REFUSED: Non-HTTPS URL or HTTPS->HTTP downgrade blocked ($($CurrentUri.AbsoluteUri))."
        }
        $Req = [System.Net.HttpWebRequest]::Create($CurrentUri)
        $Req.AllowAutoRedirect = $false
        $Req.UserAgent = "crowdsourcecompute-installer"
        $Req.Timeout = 60000
        $Resp = $null
        try {
            try {
                $Resp = [System.Net.HttpWebResponse]$Req.GetResponse()
            } catch [System.Net.WebException] {
                if ($_.Exception.Response) {
                    $Resp = [System.Net.HttpWebResponse]$_.Exception.Response
                } else {
                    throw
                }
            }
            $Code = [int]$Resp.StatusCode
            if ($Code -in 301, 302, 303, 307, 308) {
                if ($Hop -ge $MaxRedirects) {
                    throw "REFUSED: Too many redirects downloading $Url."
                }
                $Location = $Resp.Headers["Location"]
                if (-not $Location) {
                    throw "REFUSED: Redirect missing Location header for $($CurrentUri.AbsoluteUri)."
                }
                $CurrentUri = New-Object System.Uri($CurrentUri, $Location)
                continue
            }
            if ($Code -lt 200 -or $Code -ge 300) {
                throw "REFUSED: Download failed for $($CurrentUri.AbsoluteUri) (HTTP $Code)."
            }
            $InStream = $Resp.GetResponseStream()
            $OutStream = [System.IO.File]::Open($OutFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
            try {
                $InStream.CopyTo($OutStream)
            } finally {
                $OutStream.Dispose()
                $InStream.Dispose()
            }
            return
        } finally {
            if ($Resp) { $Resp.Dispose() }
        }
    }
    throw "REFUSED: Redirect limit exceeded downloading $Url."
}

$Repo = if ($env:CSC_REPO) { $env:CSC_REPO } else { "aiwatchdogsindia/crowdsourcecompute" }
$Version = if ($env:CSC_VERSION) { $env:CSC_VERSION } else { "latest" }
$BinDir = if ($env:CSC_BIN_DIR) { $env:CSC_BIN_DIR } else { Join-Path $env:LOCALAPPDATA "crowdsourcecompute\bin" }

if ($Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' -or $Repo -match '\.\.') {
    throw "REFUSED: invalid CSC_REPO '$Repo' (expected owner/repo using [A-Za-z0-9._-])."
}
if ($Version -ne "latest" -and ($Version -notmatch '^[A-Za-z0-9._+-]+$' -or $Version.StartsWith("-") -or $Version -match '\.\.')) {
    throw "REFUSED: invalid CSC_VERSION '$Version' (expected 'latest' or a valid release tag such as v2.9.0)."
}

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
    Download-HttpsOnly -Url "$BaseUrl/$Archive" -OutFile $ArchivePath
    Download-HttpsOnly -Url "$BaseUrl/SHA256SUMS" -OutFile $SumsPath

    $Expected = $null
    foreach ($Line in Get-Content $SumsPath) {
        if ($Line.TrimEnd("`r") -match "^([0-9a-fA-F]{64})\s+\*?$([Regex]::Escape($Archive))$") {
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

    $NormBinDir = $BinDir.Trim().TrimEnd("\", "/").ToLowerInvariant()
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $ExistingEntries = @()
    if (-not [string]::IsNullOrWhiteSpace($UserPath)) {
        $ExistingEntries = $UserPath -split ";" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }
    $AlreadyInPath = $ExistingEntries | Where-Object {
        $_.Trim().TrimEnd("\", "/").ToLowerInvariant() -eq $NormBinDir
    }
    if (-not $AlreadyInPath) {
        $NewUserPath = if ($ExistingEntries.Count -eq 0) {
            $BinDir
        } else {
            ($ExistingEntries + $BinDir) -join ";"
        }
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
    }
    $SessionEntries = @()
    if (-not [string]::IsNullOrWhiteSpace($env:Path)) {
        $SessionEntries = $env:Path -split ";" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }
    $AlreadyInSession = $SessionEntries | Where-Object {
        $_.Trim().TrimEnd("\", "/").ToLowerInvariant() -eq $NormBinDir
    }
    if (-not $AlreadyInSession) {
        $env:Path = if ($SessionEntries.Count -eq 0) { $BinDir } else { ($SessionEntries + $BinDir) -join ";" }
    }

    Write-Host "Installed crowdsourcecompute.exe to $BinDir (SHA-256 verified)."
    Write-Host "Next: crowdsourcecompute --help"
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TmpDir
}
