[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int]$Port = 7100,

    [Alias('Host')]
    [string]$BindHost = 'localhost',

    [string]$Python = 'python',

    [string]$StateDir,

    [switch]$OpenBrowser
)

$ErrorActionPreference = 'Stop'
$utf8 = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = $utf8
[Console]::OutputEncoding = $utf8
$root = $PSScriptRoot
$entryPoint = Join-Path $root 'start_demo.py'
$sqlSafeProcessPattern = '(?i)(?:^|\s|\\|/|")start_demo\.py(?:"|\s|$)'

function Stop-ProcessTree {
    param([Parameter(Mandatory)][int]$RootId)

    $children = Get-CimInstance Win32_Process `
        -Filter "ParentProcessId = $RootId" -ErrorAction SilentlyContinue
    foreach ($child in $children) {
        Stop-ProcessTree -RootId $child.ProcessId
    }

    if (Get-Process -Id $RootId -ErrorAction SilentlyContinue) {
        Stop-Process -Id $RootId -ErrorAction SilentlyContinue
        Wait-Process -Id $RootId -Timeout 10 -ErrorAction SilentlyContinue
    }
}

function Test-SqlSafeCommandLine {
    param([AllowNull()][string]$CommandLine)
    return $CommandLine -match $sqlSafeProcessPattern
}

function Get-ListenerIds {
    return @(
        Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty OwningProcess -Unique
    )
}

function Stop-SqlSafeOnPort {
    foreach ($listenerId in (Get-ListenerIds)) {
        $oldProcess = Get-CimInstance Win32_Process -Filter "ProcessId = $listenerId"
        if (-not $oldProcess) {
            continue
        }
        if (-not (Test-SqlSafeCommandLine $oldProcess.CommandLine)) {
            throw "Порт $Port занят другим процессом (PID $listenerId): $($oldProcess.Name). Он не будет остановлен."
        }

        Write-Host "Останавливаю SQLSafe, PID $listenerId..."
        $rootProcessId = $listenerId
        $parent = Get-CimInstance Win32_Process `
            -Filter "ProcessId = $($oldProcess.ParentProcessId)" -ErrorAction SilentlyContinue
        if ($parent -and (Test-SqlSafeCommandLine $parent.CommandLine)) {
            $rootProcessId = $parent.ProcessId
        }
        Stop-ProcessTree -RootId $rootProcessId
    }
}

function Wait-PortReleased {
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    do {
        $listeners = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
        if (-not $listeners) {
            return
        }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)

    throw "Порт $Port всё ещё занят после остановки SQLSafe."
}

function Start-SqlSafeProcess {
    param(
        [Parameter(Mandatory)][string]$PythonPath,
        [Parameter(Mandatory)][string]$StdoutLog,
        [Parameter(Mandatory)][string]$StderrLog
    )

    $arguments = @(
        '-B', '-X', 'utf8', ('"{0}"' -f $entryPoint),
        '--no-browser', '--host', $BindHost, '--port', "$Port"
    )
    if ($StateDir) {
        $resolvedStateDir = if ([System.IO.Path]::IsPathRooted($StateDir)) {
            $StateDir
        } else {
            Join-Path $root $StateDir
        }
        $arguments += @('--state-dir', ('"{0}"' -f $resolvedStateDir))
    }

    return Start-Process -FilePath $PythonPath -ArgumentList $arguments `
        -WorkingDirectory $root -RedirectStandardOutput $StdoutLog `
        -RedirectStandardError $StderrLog -PassThru
}

function Wait-SqlSafeHealth {
    param(
        [Parameter(Mandatory)]$Process,
        [Parameter(Mandatory)][string]$HealthUrl,
        [Parameter(Mandatory)][string]$StderrLog
    )

    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    $lastHealthError = $null
    try {
        while ($true) {
            if ($Process.HasExited) {
                throw "SQLSafe завершился при запуске с кодом $($Process.ExitCode). Проверьте журнал $StderrLog"
            }
            try {
                $healthRequest = [System.Net.HttpWebRequest]::Create($HealthUrl)
                $healthRequest.Method = 'GET'
                $healthRequest.Proxy = $null
                $healthRequest.Timeout = 5000
                $healthRequest.ReadWriteTimeout = 5000
                $healthResponse = $healthRequest.GetResponse()
                try {
                    if ($healthResponse.StatusCode -ne [System.Net.HttpStatusCode]::OK) {
                        throw "HTTP $([int]$healthResponse.StatusCode)"
                    }
                }
                finally {
                    $healthResponse.Dispose()
                }
                return
            }
            catch {
                $lastHealthError = $_.Exception.Message
                if ([DateTime]::UtcNow -ge $deadline) {
                    throw "SQLSafe не ответил на $HealthUrl за 30 секунд. Последняя ошибка: $lastHealthError"
                }
                Start-Sleep -Milliseconds 500
            }
        }
    }
    catch {
        if (-not $Process.HasExited) {
            Stop-ProcessTree -RootId $Process.Id
        }
        throw
    }
}

function Save-PreviousLogs {
    param(
        [Parameter(Mandatory)][string]$LogDirectory,
        [Parameter(Mandatory)][string[]]$Logs
    )

    $existingLogs = @(
        $Logs | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }
    )
    if ($existingLogs.Count -eq 0) {
        return $null
    }

    $archiveDirectory = Join-Path $LogDirectory 'archive'
    $null = New-Item -ItemType Directory -Path $archiveDirectory -Force
    $timestamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'

    foreach ($log in $existingLogs) {
        $name = [System.IO.Path]::GetFileNameWithoutExtension($log)
        $archiveName = "$name-$timestamp.log"
        $destination = Join-Path $archiveDirectory $archiveName
        if (Test-Path -LiteralPath $destination) {
            $suffix = [Guid]::NewGuid().ToString('N').Substring(0, 8)
            $destination = Join-Path $archiveDirectory "$name-$timestamp-$suffix.log"
        }
        Move-Item -LiteralPath $log -Destination $destination
    }
    return $archiveDirectory
}

if (-not (Test-Path -LiteralPath $entryPoint -PathType Leaf)) {
    throw "Не найден $entryPoint"
}
$pythonCommand = Get-Command $Python -CommandType Application | Select-Object -First 1
if (-not $pythonCommand) {
    throw "Python не найден: $Python"
}

Stop-SqlSafeOnPort
Wait-PortReleased

$logDirectory = Join-Path $root '.sqlsafe-run'
$null = New-Item -ItemType Directory -Path $logDirectory -Force
$stdoutLog = Join-Path $logDirectory "server-$Port.out.log"
$stderrLog = Join-Path $logDirectory "server-$Port.err.log"
$archiveDirectory = Save-PreviousLogs -LogDirectory $logDirectory `
    -Logs @($stdoutLog, $stderrLog)
if ($archiveDirectory) {
    Write-Host "Предыдущие журналы сохранены: $archiveDirectory"
}
$newProcess = Start-SqlSafeProcess -PythonPath $pythonCommand.Source `
    -StdoutLog $stdoutLog -StderrLog $stderrLog

$healthHost = if ($BindHost -in @('0.0.0.0', '::')) { '127.0.0.1' } else { $BindHost }
$url = "http://${healthHost}:${Port}/"
Wait-SqlSafeHealth -Process $newProcess -HealthUrl ($url + 'api/session') -StderrLog $stderrLog

$activeListener = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
    Select-Object -First 1
$activeProcessId = if ($activeListener) { $activeListener.OwningProcess } else { $newProcess.Id }
Write-Host "SQLSafe перезапущен. PID: $activeProcessId"
Write-Host "Адрес: $url"
Write-Host "Журналы: $stdoutLog и $stderrLog"
if ($OpenBrowser) {
    Start-Process $url
}
