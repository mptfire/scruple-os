# Windows PowerShell installer for ScrupleOS (zero external Python deps)
$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $RootDir ".venv"
$PyCmd = if (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { "python" }
$PyArgs = if ($PyCmd -eq "py") { @("-3") } else { @() }

& $PyCmd @PyArgs -c "import sys; assert sys.version_info >= (3, 11), 'Python 3.11+ required'"
if ($LASTEXITCODE -ne 0) {
  throw "Python 3.11 or newer is required."
}

function Write-Shim {
  if (Test-Path $VenvDir) { Remove-Item -Recurse -Force $VenvDir }
  $ScriptsDir = Join-Path $VenvDir "Scripts"
  New-Item -ItemType Directory -Force -Path $ScriptsDir | Out-Null
  $CmdPath = Join-Path $ScriptsDir "scruple-os.cmd"
  $CmdBody = "@echo off`r`nset `"PYTHONPATH=$RootDir;%PYTHONPATH%`"`r`n$PyCmd $($PyArgs -join ' ') -m scruple_os %*`r`n"
  Set-Content -Path $CmdPath -Value $CmdBody -Encoding ASCII
  Write-Host "[scruple-os] Using zero-dependency wrapper at $CmdPath"
}

Write-Host "[scruple-os] Preparing $VenvDir..."
$venvOk = $false
try {
  & $PyCmd @PyArgs -m venv $VenvDir 2>$null
  $PipExe = Join-Path $VenvDir "Scripts\pip.exe"
  if ($LASTEXITCODE -eq 0 -and (Test-Path $PipExe)) {
    & $PipExe install --quiet --no-build-isolation --no-deps -e $RootDir 2>$null
    if ($LASTEXITCODE -ne 0) {
      & $PipExe install --quiet -e $RootDir 2>$null
    }
    if ($LASTEXITCODE -eq 0) {
      $venvOk = $true
      Write-Host "[scruple-os] Installed editable package into $VenvDir."
    }
  }
} catch {
  $venvOk = $false
}

if (-not $venvOk) {
  Write-Host "[scruple-os] venv/pip unavailable; falling back to zero-dep wrapper."
  Write-Shim
}

$Exe = Join-Path $VenvDir "Scripts\scruple-os"
Write-Host ""
Write-Host "[scruple-os] Install complete."
Write-Host "Next steps:"
Write-Host "  1. Run setup wizard:  $Exe init"
Write-Host "  2. Check config:      $Exe check-config --config scruple-os.toml"
Write-Host "  3. Collect telemetry: $Exe collect --watch 60 --config scruple-os.toml"
Write-Host "  4. Start dashboard:   $Exe serve --config scruple-os.toml"
