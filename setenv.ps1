# Set up the build environment for pqenc on this Windows host.
#
# Loads the MSVC build environment from the Visual Studio 2022 BuildTools
# installation (vcvars64.bat) so cargo can find link.exe / cl.exe and so the
# `windows-msvc` target can be built. After dot-sourcing this file, normal
# `cargo build`, `cargo test`, and `cargo run` commands work in this shell.
#
# Usage (PowerShell):
#   . .\setenv.ps1
#   cargo build --release

$ErrorActionPreference = "Stop"

$vcvars = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path $vcvars)) {
    Write-Error "vcvars64.bat not found at $vcvars. Install Visual Studio 2022 Build Tools with the C++ workload (winget install Microsoft.VisualStudio.2022.BuildTools)."
}

# Run vcvars64.bat in cmd, then re-import the modified environment back into
# this PowerShell session.
$envDump = & cmd.exe /c "`"$vcvars`" >nul 2>&1 && set"
foreach ($line in $envDump) {
    if ($line -match '^([^=]+)=(.*)$') {
        Set-Item -Path ("env:" + $Matches[1]) -Value $Matches[2]
    }
}

# Make sure the MSVC rustup toolchain is the active default.
& rustup default stable-msvc | Out-Null

Write-Host "MSVC build environment loaded. rustup default: stable-msvc."
