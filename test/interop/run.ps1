# 一键跑 HTTP/3 互操作回归（Windows PowerShell）
# 用法：.\run.ps1 [-Port 8443] [--skip-build] [其它 interop.py 参数]
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$pyArgs = @($args | Where-Object { $_ -ne "--skip-build" })

$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
    if (Get-Command uv -ErrorAction SilentlyContinue) {
        uv venv .venv --python 3.12
    } else {
        python -m venv .venv
    }
}
& $py -m pip install --quiet --upgrade pip
& $py -m pip install --quiet -r requirements.txt

if (-not ($args -contains "--skip-build")) {
    cargo build --release
}

& $py interop.py @pyArgs
exit $LASTEXITCODE
