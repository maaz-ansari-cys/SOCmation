<#
.SYNOPSIS
    Focused tests for scripts\lab\socmation-tunnel.ps1: failure-tolerant logging and the single-supervisor locks.

.DESCRIPTION
    Safe by construction:
      * every supervisor uses a temporary -StateDir under %TEMP% and binds to 127.0.0.1 on test ports 19291-19296,
        so the real tunnel, its state directory and port 19201 are never touched;
      * the Wazuh VM is never contacted: the "VM" is either 192.0.2.1 (reserved TEST-NET address, unreachable) or a
        local TCP listener in this process that never answers, so ssh stops at the banner exchange and no host key
        is ever offered, accepted or written;
      * no scheduled task is registered; nothing outside the temporary directories is changed.
    Cleanup stops only processes whose command line contains this run's temporary directory.

    Run:  powershell -NoProfile -File scripts\lab\tests\socmation-tunnel.tests.ps1      (exit code 0 = all passed)
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Script = (Resolve-Path (Join-Path $PSScriptRoot '..\socmation-tunnel.ps1')).Path
$Root = Join-Path $env:TEMP ('socm-tunnel-tests-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $Root | Out-Null
$Shell = (Get-Process -Id $PID).Path
$Policy = Get-ExecutionPolicy
$results = New-Object System.Collections.ArrayList

function Check([string]$Name, [bool]$Condition, [string]$Detail = '') {
    [void]$results.Add([pscustomobject]@{ Name = $Name; Passed = $Condition })
    $mark = if ($Condition) { 'PASS' } else { 'FAIL' }
    Write-Output ("[{0}] {1}{2}" -f $mark, $Name, $(if ($Detail -and -not $Condition) { " -- $Detail" } else { '' }))
}

function Tunnel([string]$Action, [string]$Dir, [int]$Port, [string]$VmHost = '192.0.2.1', [int]$SshPort = 22) {
    & $Script -Action $Action -VmHost $VmHost -SshPort $SshPort -BindAddress 127.0.0.1 -LocalPort $Port -StateDir $Dir `
        -TaskName 'SOCmation tunnel TEST (never registered)' 2>&1 | ForEach-Object { "$_" }
}

function Start-Run([string]$Dir, [int]$Port, [string]$VmHost = '192.0.2.1', [int]$SshPort = 22) {
    $arguments = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy $Policy -File `"$Script`" -Action Run " +
                 "-VmHost $VmHost -SshPort $SshPort -BindAddress 127.0.0.1 -LocalPort $Port -StateDir `"$Dir`""
    Start-Process -FilePath $Shell -ArgumentList $arguments -WindowStyle Hidden -PassThru
}

function Get-Supervisors([string]$Dir) {
    return ,@(Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" |
              Where-Object { $_.CommandLine -and $_.CommandLine.Contains('-Action Run') -and $_.CommandLine.Contains($Dir) })
}

function Get-ForwardSsh([int]$Port) {
    return ,@(Get-CimInstance Win32_Process -Filter "Name='ssh.exe'" |
              Where-Object { $_.CommandLine -and $_.CommandLine.Contains("-L 127.0.0.1:${Port}:") })
}

function Read-StateFile([string]$Dir) {
    $file = Join-Path $Dir 'state.json'
    if (Test-Path -LiteralPath $file) { return Get-Content -LiteralPath $file -Raw | ConvertFrom-Json }
    return $null
}

function Wait-Until([scriptblock]$Condition, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) { if (& $Condition) { return $true }; Start-Sleep -Milliseconds 250 }
    return [bool](& $Condition)
}

function Log-Text([string]$Dir) {
    $file = Join-Path $Dir 'tunnel.log'
    if (Test-Path -LiteralPath $file) { return [System.IO.File]::ReadAllText($file) }
    return ''
}

try {
    # ------------------------------------------------------------------ unit: functions taken from the script
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
    $wanted = 'Get-LockName', 'Enter-Lock', 'Exit-Lock', 'Test-LockHeld', 'Write-TunnelLog', 'Move-SshLogIfLarge'
    foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
        if ($wanted -contains $fn.Name) { . ([scriptblock]::Create($fn.Extent.Text)) }
    }
    $StateDir = Join-Path $Root 'unit'
    $LogFile = Join-Path $StateDir 'tunnel.log'
    $SshLog = Join-Path $StateDir 'ssh.log'
    $BindAddress = '127.0.0.1'
    $LocalPort = 19291
    $script:LogMaxBytes = 1MB
    $script:LockWasAbandoned = $false

    Write-TunnelLog 'first line'
    Check 'log: a normal write lands in tunnel.log' ((Get-Content -LiteralPath $LogFile -Raw) -match 'first line')

    [System.IO.File]::WriteAllBytes($LogFile, (New-Object byte[] (1MB + 10)))  # oversized: rotation is due
    $hold = New-Object System.IO.FileStream($LogFile, 'Open', 'ReadWrite', 'None')  # exclusive: rotation and append fail
    $threw = $false
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try { Write-TunnelLog 'while locked'; Move-SshLogIfLarge } catch { $threw = $true }
    $watch.Stop()
    $hold.Dispose()
    Check 'log: locked log (rotation and append both fail) does not throw' (-not $threw)
    Check 'log: a failing write gives up quickly (< 5 s)' ($watch.Elapsed.TotalSeconds -lt 5) "$($watch.Elapsed.TotalSeconds) s"
    Write-TunnelLog 'after unlock'
    Check 'log: after the lock is gone the oversized log is rotated' ((Test-Path -LiteralPath "$LogFile.1") -and
                                                                     ((Get-Item -LiteralPath $LogFile).Length -lt 1KB))
    Check 'log: writing resumes after the failure' ((Get-Content -LiteralPath $LogFile -Raw) -match 'after unlock')

    $blocker = Join-Path $Root 'not-a-directory'
    Set-Content -LiteralPath $blocker -Value 'x'
    $saved = $StateDir, $LogFile
    $StateDir = Join-Path $blocker 'state'; $LogFile = Join-Path $StateDir 'tunnel.log'
    $threw = $false
    try { Write-TunnelLog 'cannot be written' } catch { $threw = $true }
    $StateDir, $LogFile = $saved
    Check 'log: an impossible log location does not throw' (-not $threw)

    $shared = New-Object System.IO.FileStream($LogFile, 'Open', 'Read', 'ReadWrite')  # a reader (e.g. Status) is harmless
    Write-TunnelLog 'while read'
    $shared.Dispose()
    Check 'log: an open reader does not block writes' ((Get-Content -LiteralPath $LogFile -Raw) -match 'while read')

    $name = Get-LockName 'port'
    Check 'lock: names are per session and contain no path' ($name -match '^Local\\SOCmation\.Tunnel\.port\.[0-9a-f]{16}$') $name
    $holder = Start-Process -FilePath $Shell -WindowStyle Hidden -PassThru -ArgumentList (
        "-NoProfile -Command `"`$m = New-Object System.Threading.Mutex(`$false, '$name'); [void]`$m.WaitOne(); Start-Sleep -Seconds 60`"")
    $seen = Wait-Until { Test-LockHeld 'port' } 10
    Check 'lock: a lock held by another process is reported as held' $seen
    Check 'lock: it cannot be taken while held' ($null -eq (Enter-Lock $name 0))
    # A named mutex only survives its owner's death if another handle is open; keep one, then crash the owner.
    $probe = New-Object System.Threading.Mutex($false, $name)
    Stop-Process -Id $holder.Id -Force
    $holder.WaitForExit(15000) | Out-Null
    $script:LockWasAbandoned = $false
    $taken = Enter-Lock $name 1000
    Check 'lock: an abandoned lock (owner killed) is taken over and reported' ($null -ne $taken -and $script:LockWasAbandoned)
    Exit-Lock $taken
    $probe.Dispose()
    Check 'lock: released after Exit-Lock' (-not (Test-LockHeld 'port'))

    # ------------------------------------------------------------------ integration: one supervisor only
    $dirA = Join-Path $Root 'A'
    $portA = 19292
    $out = Tunnel 'Start' $dirA $portA
    $stateA = Read-StateFile $dirA
    Check 'run: Start launches one supervisor' ($null -ne $stateA -and (Get-Supervisors $dirA).Count -eq 1) ($out -join ' | ')
    $out = Tunnel 'Run' $dirA $portA
    Check 'run: a second Run (same state dir) exits and says another supervisor is active' (($out -join ' ') -match 'another supervisor is active') ($out -join ' | ')
    Check 'run: the second Run did not change state.json' ((Read-StateFile $dirA).supervisorPid -eq $stateA.supervisorPid)
    $out = Tunnel 'Run' (Join-Path $Root 'A2') $portA
    Check 'run: a Run with another state dir but the same port exits too' (($out -join ' ') -match "another supervisor is active for 127\.0\.0\.1:$portA") ($out -join ' | ')
    $out = Tunnel 'Start' $dirA $portA
    Check 'run: Start while running reports already running' (($out -join ' ') -match 'Already running') ($out -join ' | ')
    $status = Tunnel 'Status' $dirA $portA
    Check 'run: Status shows the lock held by this supervisor' (($status -join ' ') -match 'Lock\s+: held by this supervisor')

    Remove-Item -LiteralPath (Join-Path $dirA 'state.json')  # state lost: Stop must still reach the real supervisor
    $out = Tunnel 'Stop' $dirA $portA
    $gone = Wait-Until { (Get-Supervisors $dirA).Count -eq 0 } 5
    Check 'stop: stops the lock owner even without state.json' ($gone -and (($out -join ' ') -match 'Tunnel stopped')) ($out -join ' | ')
    $StateDir = $dirA; $LocalPort = $portA  # the unit lock helpers now address supervisor A's locks
    Check 'stop: state and port locks are free afterwards' ((-not (Test-LockHeld 'state')) -and (-not (Test-LockHeld 'port')))

    $dirB = Join-Path $Root 'B'
    $portB = 19293
    $procs = 1..4 | ForEach-Object { Start-Run $dirB $portB }  # simultaneous starts
    Start-Sleep -Seconds 9
    $alive = Get-Supervisors $dirB
    $stateB = Read-StateFile $dirB
    Check 'race: four simultaneous Runs leave exactly one supervisor' ($alive.Count -eq 1) "alive: $($alive.Count)"
    Check 'race: state.json names the surviving supervisor' ($alive.Count -eq 1 -and $stateB -and $stateB.supervisorPid -eq $alive[0].ProcessId)
    Check 'race: the others logged that another supervisor is active' (([regex]::Matches((Log-Text $dirB), 'another supervisor is active')).Count -eq 3)
    $out = Tunnel 'Stop' $dirB $portB
    Check 'race: Stop leaves no supervisor running' (Wait-Until { (Get-Supervisors $dirB).Count -eq 0 } 5) ($out -join ' | ')

    $dirC = Join-Path $Root 'C'
    $portC = 19294
    # crash without other handles: Windows deletes the mutexes with their owner, the next supervisor creates new ones
    Tunnel 'Start' $dirC $portC | Out-Null
    $first = (Read-StateFile $dirC).supervisorPid
    Stop-Process -Id $first -Force  # state.json is now stale
    Start-Sleep -Seconds 1
    $out = Tunnel 'Start' $dirC $portC
    $second = Read-StateFile $dirC
    Check 'crash: a new supervisor starts after the old one was killed' ($second -and $second.supervisorPid -ne $first -and (Get-Supervisors $dirC).Count -eq 1) ($out -join ' | ')
    # crash while another process has the mutexes open (for example a waiting Run): they are abandoned
    $StateDir = $dirC; $LocalPort = $portC
    $probes = @((New-Object System.Threading.Mutex($false, (Get-LockName 'state'))), (New-Object System.Threading.Mutex($false, (Get-LockName 'port'))))
    Stop-Process -Id $second.supervisorPid -Force
    Start-Sleep -Seconds 1
    $runC = Start-Run $dirC $portC  # Run directly (as the logon task does), so it is the first to see the abandoned locks
    $took = Wait-Until { $s = Read-StateFile $dirC; $s -and $s.supervisorPid -eq $runC.Id } 15
    Check 'crash: an abandoned lock is taken over by the next supervisor' ($took -and (Get-Supervisors $dirC).Count -eq 1)
    Check 'crash: the takeover of the abandoned lock is logged' ((Log-Text $dirC) -match 'ended without releasing its lock')
    $probes | ForEach-Object { $_.Dispose() }
    Tunnel 'Stop' $dirC $portC | Out-Null

    # ------------------------------------------------------------------ integration: logging failure with a running ssh
    $fakeVm = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $fakeVm.Start()  # accepts TCP (backlog) but never sends an SSH banner: ssh waits, then exits after ConnectTimeout
    $fakePort = $fakeVm.LocalEndpoint.Port
    $dirD = Join-Path $Root 'D'
    $portD = 19295
    New-Item -ItemType Directory -Path $dirD | Out-Null
    $logD = Join-Path $dirD 'tunnel.log'
    [System.IO.File]::WriteAllBytes($logD, (New-Object byte[] (1MB + 10)))
    $lockD = New-Object System.IO.FileStream($logD, 'Open', 'ReadWrite', 'None')  # the supervisor cannot log at all
    try {
        $runD = Start-Run $dirD $portD '127.0.0.1' $fakePort
        $up = Wait-Until { $s = Read-StateFile $dirD; $s -and $s.sshPid -and (Get-Process -Id $s.sshPid -ErrorAction SilentlyContinue) } 20
        Check 'logfail: supervisor starts ssh although every log write fails' $up
        Start-Sleep -Seconds 3
        $sD = Read-StateFile $dirD
        $sshD = Get-ForwardSsh $portD
        Check 'logfail: supervisor still running' (-not $runD.HasExited)
        Check 'logfail: its managed ssh was not killed' ($sD -and $sshD.Count -eq 1 -and $sshD[0].ProcessId -eq $sD.sshPid)
        Check 'logfail: ssh keeps strict host-key checking and batch mode' ($sshD.Count -eq 1 -and
            $sshD[0].CommandLine.Contains('StrictHostKeyChecking=yes') -and $sshD[0].CommandLine.Contains('BatchMode=yes'))
    } finally {
        $lockD.Dispose()
    }
    # reconnects (ssh gives up on the silent "VM" after ConnectTimeout=10 s): never more than one ssh at a time
    $max = 0
    $deadline = (Get-Date).AddSeconds(32)
    while ((Get-Date) -lt $deadline) { $max = [Math]::Max($max, (Get-ForwardSsh $portD).Count); Start-Sleep -Milliseconds 500 }
    $textD = Log-Text $dirD
    Check 'reconnect: ssh exited and was restarted' (($textD -match 'ssh exited') -and ($textD -match 'reconnecting in')) $textD
    Check 'reconnect: never more than one ssh process for the forward' ($max -le 1) "max $max"
    Check 'logfail: the oversized log was rotated once writable again' (Test-Path -LiteralPath "$logD.1")
    $out = Tunnel 'Stop' $dirD $portD
    $clean = Wait-Until { ((Get-Supervisors $dirD).Count -eq 0) -and ((Get-ForwardSsh $portD).Count -eq 0) } 10
    Check 'stop: supervisor and its ssh are gone' $clean ($out -join ' | ')
    $fakeVm.Stop()
} finally {
    foreach ($p in @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($Root) })) {
        Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
    }
    foreach ($port in 19291..19296) {
        foreach ($ssh in (Get-ForwardSsh $port)) { Stop-Process -Id $ssh.ProcessId -Force -ErrorAction SilentlyContinue }
    }
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue
}

$failed = @($results | Where-Object { -not $_.Passed }).Count
Write-Output ("{0} passed, {1} failed" -f ($results.Count - $failed), $failed)
if ($failed) { exit 1 }
exit 0
