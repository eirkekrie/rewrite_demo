[CmdletBinding()]
param(
    [string]$Model,
    [string]$ReviewerModel,
    [string]$BaseUrl,
    [ValidateRange(1, 65535)]
    [int]$LmPort = 1234
)

$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$root = Split-Path -Parent $PSScriptRoot
$python = Get-Command python -CommandType Application |
    Select-Object -First 1 -ExpandProperty Source

if (-not $python) {
    throw 'Python не найден. Для SQLSafe нужен CPython 3.11 или новее.'
}
& $python -B -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
if ($LASTEXITCODE -ne 0) {
    throw 'Для SQLSafe нужен Python 3.11 или новее.'
}

if ($PSBoundParameters.ContainsKey('LmPort')) { $env:LM_STUDIO_PORT = "$LmPort" }
if ($BaseUrl) { $env:LM_STUDIO_BASE_URL = $BaseUrl }
if ($Model) { $env:LM_STUDIO_MODEL = $Model }
if ($ReviewerModel) { $env:LM_STUDIO_REVIEWER_MODEL = $ReviewerModel }

Push-Location -LiteralPath $root
try {
    @'
from saqt.server import InteractiveDemo

status = InteractiveDemo.lm_status()
if not status["connected"]:
    raise SystemExit(status["message"])
if not status["model_ready"] or not status["reviewer_ready"]:
    print("Доступные идентификаторы моделей", ", ".join(status["available_chat_models"]))
    raise SystemExit("Укажите LM_STUDIO_MODEL и при необходимости LM_STUDIO_REVIEWER_MODEL.")
print(f"LLM-1 {status['model']}, LLM-2 {status['reviewer']}")
'@ | & $python -B -X utf8 -
    if ($LASTEXITCODE -ne 0) {
        throw 'Проверьте настройки локального сервера LM Studio.'
    }
}
finally {
    Pop-Location
}

Write-Host 'Из корня проекта запустите python -B -X utf8 start_demo.py'
