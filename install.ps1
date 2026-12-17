# Install `anyconnect` on Windows from a GitHub release. No administrator
# rights: it goes into your own profile and your user PATH.
#
#   irm https://raw.githubusercontent.com/hujianxiong/anyconnect/main/install.ps1 | iex
#
# Settings (environment variables):
#   ANYCONNECT_VERSION    release tag to install, e.g. v1.3.0 (default: latest)
#   ANYCONNECT_BIN_DIR    install directory
#                         (default: %LOCALAPPDATA%\Programs\anyconnect)
#   ANYCONNECT_DOWNLOAD   base URL of the release files, for a mirror or a test
#
# Everything runs inside a script block: piped into iex, a bare `exit` would
# close the user's PowerShell window, and variables would leak into it.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue' # the progress bar slows downloads

    $repo = 'hujianxiong/anyconnect'
    $version = if ($env:ANYCONNECT_VERSION) { $env:ANYCONNECT_VERSION } else { 'latest' }
    $binDir = if ($env:ANYCONNECT_BIN_DIR) { $env:ANYCONNECT_BIN_DIR } else {
        Join-Path $env:LOCALAPPDATA 'Programs\anyconnect'
    }
    if ($env:ANYCONNECT_DOWNLOAD) {
        $base = $env:ANYCONNECT_DOWNLOAD.TrimEnd('/')
    } elseif ($version -eq 'latest') {
        $base = "https://github.com/$repo/releases/latest/download"
    } else {
        $base = "https://github.com/$repo/releases/download/$version"
    }

    # Windows PowerShell 5.1 may default to TLS 1.0, which GitHub refuses.
    [Net.ServicePointManager]::SecurityProtocol =
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    # PROCESSOR_ARCHITEW6432 is set when a 32-bit or emulated shell runs on a
    # 64-bit system; it names the real architecture.
    $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    switch ($arch) {
        'AMD64' { $goarch = 'amd64' }
        'ARM64' { $goarch = 'arm64' }
        default { throw "anyconnect: unsupported architecture $arch" }
    }

    $asset = "anyconnect_windows_$goarch.zip"
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("anyconnect-" + [Guid]::NewGuid())
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Write-Host "Downloading $asset ($version)"
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile (Join-Path $tmp $asset)
        Invoke-WebRequest -UseBasicParsing -Uri "$base/checksums.txt" -OutFile (Join-Path $tmp 'checksums.txt')

        Write-Host 'Verifying checksum'
        $line = Get-Content (Join-Path $tmp 'checksums.txt') |
            Where-Object { $_ -match "^([0-9a-f]{64})\s+\*?$([regex]::Escape($asset))$" } |
            Select-Object -First 1
        if (-not $line) { throw "anyconnect: $asset is not listed in checksums.txt" }
        $want = ($line -split '\s+')[0].ToLower()
        $got = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $asset)).Hash.ToLower()
        if ($got -ne $want) { throw "anyconnect: checksum mismatch for $asset" }

        Expand-Archive -Path (Join-Path $tmp $asset) -DestinationPath (Join-Path $tmp 'x') -Force
        New-Item -ItemType Directory -Force -Path $binDir | Out-Null
        $exe = Join-Path $binDir 'anyconnect.exe'
        Copy-Item (Join-Path $tmp 'x\anyconnect.exe') $exe -Force
        # Clear the downloaded-from-the-internet mark, if anything set one.
        Unblock-File $exe
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }

    Write-Host "Installed $exe ($(& $exe --version))"

    # Seed %USERPROFILE%\.anyconnectconfig.ini on first install; init never overwrites.
    & $exe init

    $found = $false
    foreach ($root in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if (-not $root) { continue }
        foreach ($product in 'Cisco Secure Client', 'Cisco AnyConnect Secure Mobility Client') {
            if (Test-Path (Join-Path $root "Cisco\$product\vpncli.exe")) { $found = $true }
        }
    }
    if (-not $found) {
        Write-Warning 'Cisco Secure Client vpncli.exe not found - install the Cisco client first.'
    }

    # Add the install directory to the user PATH (no admin rights needed), and
    # to this session's PATH so the command works right away.
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @($userPath -split ';' | Where-Object { $_ })
    if ($parts -notcontains $binDir) {
        [Environment]::SetEnvironmentVariable('Path', (($parts + $binDir) -join ';'), 'User')
        Write-Host "Added $binDir to your user PATH (new terminals pick it up)."
    }
    if (($env:Path -split ';') -notcontains $binDir) { $env:Path = "$env:Path;$binDir" }

    Write-Host ''
    Write-Host "Next: edit $(Join-Path $HOME '.anyconnectconfig.ini'), then run  anyconnect list  and  anyconnect <profile>"
}
