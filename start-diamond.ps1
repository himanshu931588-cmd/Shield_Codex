$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Host 'Python 3.10 or newer was not found. Install Python and enable the python command, then retry.' -ForegroundColor Red
    exit 1
}
Set-Location $root
Write-Host 'Starting Diamond local monitor...' -ForegroundColor Cyan
Write-Host 'Open http://127.0.0.1:47831 in your browser. Press Ctrl+C here to stop.' -ForegroundColor DarkGray
python .\diamond_server.py
