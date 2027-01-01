# Builds the Rust core (crates/sealdrive-ffi) as sealdrive_ffi.dll for the Windows app, x64 and ARM64.
# Needs rustup with the x86_64-pc-windows-msvc and aarch64-pc-windows-msvc targets, and the MSVC build tools for both
# architectures (Visual Studio Build Tools: "MSVC x64/x86" and "MSVC ARM64" components).
# -Tests: for `dotnet test -p:CoreProfile=checks`. Accepts the fast, weak passwords of the tests: never for the app.
param([string[]] $Targets = @('x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc'), [switch] $Tests)
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    foreach ($t in $Targets) {
        if ($Tests) { cargo build --profile checks -p sealdrive-ffi --features insecure-tests --target $t }
        else { cargo build --release -p sealdrive-ffi --target $t }
        if ($LASTEXITCODE) { exit $LASTEXITCODE }
    }
}
finally {
    Pop-Location
}
