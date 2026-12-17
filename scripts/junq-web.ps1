$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Py = if ($env:PYTHON) { $env:PYTHON } else { "python" }
$Data = if ($env:JUNQ_WEB_DATA) { $env:JUNQ_WEB_DATA } else { Join-Path $Root "web-state.json" }
& $Py (Join-Path $Root "tools\junq_web.py") --data $Data @args
exit $LASTEXITCODE
