<#
.SYNOPSIS
    SOCmation lab: keep the SSH tunnel to the Wazuh Indexer running in the background on Windows.

.DESCRIPTION
    Forwards <BindAddress>:<LocalPort> on this Windows host (default 192.168.32.1:19201, the VMware VMnet8
    address) through SSH to <RemoteHost>:<RemotePort> on the Wazuh VM (default 127.0.0.1:9200, the Indexer).
    The Indexer stays loopback-only on the VM; nothing on the VM, in Windows Firewall or in VMware is changed.

    Actions
      Check          read-only preflight: ssh, key, VMnet8 address, port, VM reachability, host key, lab config
      Start          start the supervisor in the background (hidden); it starts ssh and reconnects after failures
      Stop           stop the supervisor and its ssh process cleanly
      Status         supervisor, ssh, listener, scheduled task and the last log lines
      Run            the supervisor loop itself (used by Start and by the optional scheduled task)
      InstallTask    register a Task Scheduler task that runs the supervisor at your logon (asks to confirm)
      UninstallTask  remove that task (asks to confirm)

    Security properties
      * Key authentication only (BatchMode=yes, password and keyboard-interactive disabled): never asks for or
        stores a password. The private key is used in place and never copied.
      * StrictHostKeyChecking=yes: the VM host key must already be in your known_hosts (from your first,
        verified manual connection). A changed or unknown host key stops the supervisor; it is never accepted.
      * The forward binds only to BindAddress (the VMnet8 address), never to all interfaces.
      * Keepalives: ServerAliveInterval=15, ServerAliveCountMax=3, TCPKeepAlive=yes; a dead link ends ssh within
        about 45 s and the supervisor reconnects with back-off (5 s doubling up to RetryMaxSeconds).
      * The log (%LOCALAPPDATA%\SOCmation\tunnel\tunnel.log) records connection events and ssh error lines only.
        There are no credentials to record: no password exists and the key content is never read. Logging is best
        effort: a log that cannot be written or rotated never stops the supervisor or its ssh process.
      * One supervisor per state directory and per forwarded address: Run holds two named mutexes for its whole
        life; a second Run exits without changes and says another supervisor is active.

    The Wazuh VM address is not hard-coded: pass -VmHost or set the SOCMATION_TUNNEL_VM environment variable.
    BindAddress and LocalPort may also come from SOCMATION_TUNNEL_BIND and SOCMATION_TUNNEL_PORT.

.EXAMPLE
    .\scripts\lab\socmation-tunnel.ps1 -Action Check -VmHost 192.168.32.144
.EXAMPLE
    .\scripts\lab\socmation-tunnel.ps1 -Action Start -VmHost 192.168.32.144
.EXAMPLE
    .\scripts\lab\socmation-tunnel.ps1 -Action Status
.EXAMPLE
    .\scripts\lab\socmation-tunnel.ps1 -Action InstallTask -VmHost 192.168.32.144 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateSet('Check', 'Start', 'Stop', 'Status', 'Run', 'InstallTask', 'UninstallTask')]
    [string]$Action = 'Status',
    [string]$VmHost = $env:SOCMATION_TUNNEL_VM,
    [string]$BindAddress = $(if ($env:SOCMATION_TUNNEL_BIND) { $env:SOCMATION_TUNNEL_BIND } else { '192.168.32.1' }),
    [ValidateRange(1024, 65535)]
    [int]$LocalPort = $(if ($env:SOCMATION_TUNNEL_PORT) { [int]$env:SOCMATION_TUNNEL_PORT } else { 19201 }),
    [string]$RemoteHost = '127.0.0.1',
    [ValidateRange(1, 65535)]
    [int]$RemotePort = 9200,
    [ValidateRange(1, 65535)]
    [int]$SshPort = 22,
    [string]$User = 'socmtunnel',
    [string]$KeyFile = (Join-Path $env:USERPROFILE '.ssh\socmation_wazuh_tunnel'),
    [string]$HostKeyAlias = '',
    [ValidateRange(5, 3600)]
    [int]$RetryMaxSeconds = 120,
    [string]$StateDir = (Join-Path $env:LOCALAPPDATA 'SOCmation\tunnel'),
    [string]$TaskName = 'SOCmation Wazuh tunnel'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$LogFile = Join-Path $StateDir 'tunnel.log'
$SshLog = Join-Path $StateDir 'ssh.log'
$StateFile = Join-Path $StateDir 'state.json'
$StopFlag = Join-Path $StateDir 'stop.flag'
$Forward = "${BindAddress}:${LocalPort}:${RemoteHost}:${RemotePort}"
$ScriptPath = $MyInvocation.MyCommand.Path
$LabConfig = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'config\socmation.lab.yaml'  # scripts\lab -> project root

# ----------------------------------------------------------------------------- helpers

$script:LogMaxBytes = 1MB
$script:LockWasAbandoned = $false

# Named locks (per Windows logon session, "Local\"). Names carry a hash, never a path or a secret.
#   state : one supervisor per state directory, so Stop and Status always address the supervisor that owns it
#   port  : one supervisor per forwarded address (BindAddress:LocalPort), whatever its state directory
#   log   : serializes log writes and rotation between the supervisor and Start/Stop/Status
function Get-LockName([string]$Kind) {
    $key = if ($Kind -eq 'port') { "${BindAddress}:$LocalPort" } else { [System.IO.Path]::GetFullPath($StateDir).TrimEnd('\').ToLowerInvariant() }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $digest = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($key)) } finally { $sha.Dispose() }
    return 'Local\SOCmation.Tunnel.{0}.{1}' -f $Kind, (-join ($digest[0..7] | ForEach-Object { $_.ToString('x2') }))
}

function Enter-Lock([string]$Name, [int]$TimeoutMs = 0) {
    # Returns the owned mutex, or $null when another process holds it. Throws only if the mutex cannot be created.
    $mutex = New-Object System.Threading.Mutex($false, $Name)
    try {
        if ($mutex.WaitOne($TimeoutMs)) { return $mutex }
    } catch [System.Threading.AbandonedMutexException] {
        $script:LockWasAbandoned = $true  # the previous owner ended without releasing it; this process owns it now
        return $mutex
    }
    $mutex.Dispose()
    return $null
}

function Exit-Lock($Mutex) {
    if (-not $Mutex) { return }
    try { $Mutex.ReleaseMutex() } catch { }
    $Mutex.Dispose()
}

function Test-LockHeld([string]$Kind) {
    # True when another process owns the lock. Never call this from the process that owns it.
    $mutex = Enter-Lock (Get-LockName $Kind)
    if ($mutex) { Exit-Lock $mutex; return $false }
    return $true
}

function Write-TunnelLog([string]$Message) {
    # Never throws: a full disk, a locked or unwritable log file or a failed rotation must not stop the supervisor
    # or its ssh process. The line is then only lost from the file (it is still available with -Verbose).
    $line = '{0} {1}' -f [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'), $Message
    Write-Verbose $line
    $lock = $null
    try {
        if (-not (Test-Path -LiteralPath $StateDir)) { New-Item -ItemType Directory -Force -Path $StateDir | Out-Null }
        try { $lock = Enter-Lock (Get-LockName 'log') 2000 } catch { $lock = $null }  # write anyway without it
        try {
            if ((Test-Path -LiteralPath $LogFile) -and (Get-Item -LiteralPath $LogFile).Length -gt $script:LogMaxBytes) {
                Move-Item -LiteralPath $LogFile -Destination "$LogFile.1" -Force
            }
        } catch { }  # rotation failed (file in use): keep appending to the current file
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($line + "`r`n")
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            try {
                $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
                $stream = New-Object System.IO.FileStream($LogFile, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, $share)
                try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
                return
            } catch {
                Start-Sleep -Milliseconds (100 * $attempt)
            }
        }
    } catch {
        # deliberately ignored: logging is best effort
    } finally {
        Exit-Lock $lock
    }
}

function Move-SshLogIfLarge {
    # ssh keeps ssh.log open while it runs (-E), so it is rotated only here: by the supervisor, before it starts ssh.
    try {
        if ((Test-Path -LiteralPath $SshLog) -and (Get-Item -LiteralPath $SshLog).Length -gt $script:LogMaxBytes) {
            Move-Item -LiteralPath $SshLog -Destination "$SshLog.1" -Force
        }
    } catch {
        Write-TunnelLog "ssh.log not rotated ($($_.Exception.GetType().Name)); appending to it"
    }
}

function Assert-Settings {
    if (-not $VmHost) {
        throw 'No Wazuh VM address: pass -VmHost <address> or set the SOCMATION_TUNNEL_VM environment variable.'
    }
    # Values end up on the ssh command line: allow plain host names and addresses only (no options, no spaces).
    if ($VmHost -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]*$') { throw "Invalid -VmHost '$VmHost'." }
    if ($RemoteHost -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]*$') { throw "Invalid -RemoteHost '$RemoteHost'." }
    if ($User -notmatch '^[a-z_][a-z0-9_-]{0,31}$') { throw "Invalid -User '$User'." }
    if ($HostKeyAlias -and $HostKeyAlias -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') { throw "Invalid -HostKeyAlias." }
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($BindAddress, [ref]$parsed) -or
        $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
        $BindAddress -eq '0.0.0.0') {
        throw "-BindAddress must be one specific IPv4 address of this host (the VMnet8 address), not '$BindAddress'."
    }
    if ($KeyFile -match '"') { throw 'Invalid -KeyFile.' }
}

function Get-SshExe {
    $command = Get-Command ssh.exe -ErrorAction SilentlyContinue
    if (-not $command) { throw 'ssh.exe not found. Install the Windows "OpenSSH Client" optional feature.' }
    return $command.Source
}

function Get-CommandLine([int]$ProcessId) {
    $process = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue
    if ($process) { return [string]$process.CommandLine }
    return $null
}

function Read-State {
    if (-not (Test-Path -LiteralPath $StateFile)) { return $null }
    try { return Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json } catch { return $null }
}

function Save-State([hashtable]$State) {
    New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
    ($State | ConvertTo-Json) | Set-Content -LiteralPath $StateFile -Encoding UTF8
}

function Get-Supervisor {
    $state = Read-State
    if (-not $state -or -not $state.supervisorPid) { return $null }
    $line = Get-CommandLine $state.supervisorPid
    if ($line -and $line -match [regex]::Escape((Split-Path -Leaf $ScriptPath)) -and $line -match '-Action Run') {
        return Get-Process -Id $state.supervisorPid -ErrorAction SilentlyContinue
    }
    return $null
}

function Test-OurSsh([int]$ProcessId, [string]$ForwardSpec) {
    $line = Get-CommandLine $ProcessId
    return [bool]($line -and $line -match 'ssh' -and $line -match [regex]::Escape("-L $ForwardSpec"))
}

function Get-Listeners {
    Get-NetTCPConnection -State Listen -LocalPort $LocalPort -ErrorAction SilentlyContinue |
        Where-Object { @($BindAddress, '0.0.0.0', '::') -contains $_.LocalAddress }
}

function Describe-Listener($Listener) {
    $process = Get-Process -Id $Listener.OwningProcess -ErrorAction SilentlyContinue
    $name = if ($process) { $process.ProcessName } else { 'unknown' }
    return '{0}:{1} by {2} (pid {3})' -f $Listener.LocalAddress, $Listener.LocalPort, $name, $Listener.OwningProcess
}

function Test-BindAddress {
    return [bool](Get-NetIPAddress -IPAddress $BindAddress -ErrorAction SilentlyContinue)
}

function Test-TcpPort([string]$HostName, [int]$Port, [int]$TimeoutMs = 3000) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($HostName, $Port)
        return ($task.Wait($TimeoutMs) -and $client.Connected)
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

function Get-SshArguments {
    $options = @(
        '-N', '-T', '-i', ('"{0}"' -f $KeyFile), '-p', $SshPort, '-L', $Forward,
        '-o', 'BatchMode=yes', '-o', 'PasswordAuthentication=no', '-o', 'KbdInteractiveAuthentication=no',
        '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ExitOnForwardFailure=yes',
        '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3', '-o', 'TCPKeepAlive=yes',
        '-o', 'ConnectTimeout=10', '-o', 'LogLevel=ERROR', '-E', ('"{0}"' -f $SshLog)
    )
    if ($HostKeyAlias) { $options += @('-o', "HostKeyAlias=$HostKeyAlias") }
    $options += "$User@$VmHost"
    return ($options -join ' ')
}

function Get-NewSshErrors([long]$Offset) {
    if (-not (Test-Path -LiteralPath $SshLog)) { return '' }
    try { $text = [System.IO.File]::ReadAllText($SshLog) } catch { return '' }  # unreadable log: no detail, no crash
    if ($Offset -gt $text.Length) { $Offset = 0 }  # rotated
    $lines = $text.Substring([int]$Offset) -split "`r?`n" | Where-Object { $_.Trim() }
    return (($lines | Select-Object -Last 3) -join ' | ')
}

function Wait-OrStop([int]$Seconds) {
    for ($i = 0; $i -lt $Seconds; $i++) {
        if (Test-Path -LiteralPath $StopFlag) { return }
        Start-Sleep -Seconds 1
    }
}

function Get-RunArguments([bool]$IncludeVmHost) {
    $policy = Get-ExecutionPolicy  # the policy this script is already running under; never widened here
    $parts = @('-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-ExecutionPolicy', $policy,
               '-File', ('"{0}"' -f $ScriptPath), '-Action', 'Run',
               '-BindAddress', $BindAddress, '-LocalPort', $LocalPort, '-RemoteHost', $RemoteHost,
               '-RemotePort', $RemotePort, '-SshPort', $SshPort, '-User', $User, '-KeyFile', ('"{0}"' -f $KeyFile),
               '-RetryMaxSeconds', $RetryMaxSeconds, '-StateDir', ('"{0}"' -f $StateDir))
    if ($IncludeVmHost) { $parts += @('-VmHost', $VmHost) }
    if ($HostKeyAlias) { $parts += @('-HostKeyAlias', $HostKeyAlias) }
    return ($parts -join ' ')
}

# ----------------------------------------------------------------------------- supervisor

function Invoke-Supervisor {
    Assert-Settings
    $sshExe = Get-SshExe
    # Both locks are taken before anything is written, so state.json only ever describes the supervisor that owns
    # this state directory and port. Mutexes are released in finally (normal exit, fatal stop or exception); if the
    # process is killed, Windows marks them abandoned and the next supervisor takes over.
    $locks = New-Object System.Collections.ArrayList
    try {
        foreach ($kind in @('state', 'port')) {
            $lock = Enter-Lock (Get-LockName $kind) 2000
            if (-not $lock) {
                $owner = Get-Supervisor
                $who = if ($owner) { " (pid $($owner.Id))" } else { '' }
                $scope = if ($kind -eq 'state') { "state directory $StateDir" } else { "${BindAddress}:$LocalPort" }
                $message = "another supervisor is active for $scope$who; this instance exits without changes"
                Write-TunnelLog $message
                Write-Output $message
                return
            }
            [void]$locks.Add($lock)
        }
        $existing = Get-Supervisor
        if ($existing -and $existing.Id -ne $PID) {
            Write-TunnelLog "supervisor already running (pid $($existing.Id)); this instance exits"
            Write-Output "supervisor already running (pid $($existing.Id)); this instance exits"
            return
        }
        if ($script:LockWasAbandoned) {
            Write-TunnelLog 'the previous supervisor ended without releasing its lock (crash or forced stop); taking over'
        }
        Invoke-SupervisorLoop $sshExe
    } finally {
        for ($i = $locks.Count - 1; $i -ge 0; $i--) { Exit-Lock $locks[$i] }
    }
}

function Invoke-SupervisorLoop([string]$sshExe) {
    Remove-Item -LiteralPath $StopFlag -ErrorAction SilentlyContinue
    $base = @{ supervisorPid = $PID; sshPid = $null; forward = $Forward; vm = "$User@${VmHost}:$SshPort"
               startedAt = [DateTime]::UtcNow.ToString('o') }
    Save-State $base
    Write-TunnelLog "supervisor started (pid $PID): forward $Forward via $User@${VmHost}:$SshPort"
    $delay = 5
    $lastWait = ''
    $proc = $null
    try {
        while (-not (Test-Path -LiteralPath $StopFlag)) {
            $wait = $null
            $listeners = @(Get-Listeners)
            if (-not (Test-BindAddress)) {
                $wait = "address $BindAddress is not present on this host (is the VMware VMnet8 adapter enabled?)"
            } elseif ($listeners.Count -gt 0) {
                $wait = 'port in use: ' + (($listeners | ForEach-Object { Describe-Listener $_ }) -join '; ')
            } elseif (-not (Test-TcpPort $VmHost $SshPort)) {
                $wait = "Wazuh VM ${VmHost}:$SshPort is not reachable (VM off or still booting?)"
            }
            if ($wait) {
                if ($wait -ne $lastWait) { Write-TunnelLog "waiting: $wait; retrying with back-off up to ${RetryMaxSeconds}s" }
                $lastWait = $wait
                Wait-OrStop $delay
                $delay = [Math]::Min($delay * 2, $RetryMaxSeconds)
                continue
            }
            $lastWait = ''
            Move-SshLogIfLarge
            $offset = 0
            if (Test-Path -LiteralPath $SshLog) { $offset = (Get-Item -LiteralPath $SshLog).Length }
            $started = Get-Date
            $proc = Start-Process -FilePath $sshExe -ArgumentList (Get-SshArguments) -WindowStyle Hidden -PassThru
            $null = $proc.Handle  # keeps ExitCode readable after exit (Windows PowerShell)
            $base.sshPid = $proc.Id
            Save-State $base
            Write-TunnelLog "ssh started (pid $($proc.Id))"
            $announced = $false
            while (-not $proc.HasExited -and -not (Test-Path -LiteralPath $StopFlag)) {
                if (-not $announced -and @(Get-Listeners | Where-Object { $_.OwningProcess -eq $proc.Id }).Count -gt 0) {
                    Write-TunnelLog "tunnel up: listening on ${BindAddress}:$LocalPort -> ${RemoteHost}:$RemotePort on the VM"
                    $announced = $true
                }
                Start-Sleep -Seconds 2
            }
            if (-not $proc.HasExited) { break }  # stop requested; ssh is stopped in finally
            $lived = [int]((Get-Date) - $started).TotalSeconds
            $errors = Get-NewSshErrors $offset
            $suffix = if ($errors) { ": $errors" } else { '' }
            Write-TunnelLog ("ssh exited (code {0}) after {1}s{2}" -f $proc.ExitCode, $lived, $suffix)
            $base.sshPid = $null
            Save-State $base
            if ($errors -match 'Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED|Permission denied|UNPROTECTED PRIVATE KEY|bad permissions|no such identity|Bad configuration') {
                Write-TunnelLog 'fatal: this needs operator action (host key or key file); not retrying. See docs/lab/wazuh-tunnel-windows.md'
                break
            }
            if ($lived -ge 60) { $delay = 5 }  # it had been working: retry quickly
            Write-TunnelLog "reconnecting in ${delay}s"
            Wait-OrStop $delay
            $delay = [Math]::Min($delay * 2, $RetryMaxSeconds)
        }
    } finally {
        if ($proc -and -not $proc.HasExited) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            Write-TunnelLog "ssh stopped (pid $($proc.Id))"
        }
        Remove-Item -LiteralPath $StateFile, $StopFlag -ErrorAction SilentlyContinue
        Write-TunnelLog 'supervisor stopped'
    }
}

# ----------------------------------------------------------------------------- actions

function Invoke-Check {
    # Read-only. Sets $script:CheckProblems; changes nothing on this host or the VM.
    $problems = 0
    function Report([string]$Result, [string]$Name, [string]$Detail) {
        Write-Output ('[{0,-4}] {1}: {2}' -f $Result, $Name, $Detail)
    }
    try { Assert-Settings; Report 'ok' 'settings' "forward $Forward via $User@${VmHost}:$SshPort" }
    catch { Report 'FAIL' 'settings' $_.Exception.Message; $script:CheckProblems = 1; return }
    try { Report 'ok' 'ssh client' (Get-SshExe) } catch { Report 'FAIL' 'ssh client' $_.Exception.Message; $problems++ }
    if (Test-Path -LiteralPath $KeyFile) { Report 'ok' 'private key' "$KeyFile (content not read)" }
    else { Report 'FAIL' 'private key' "$KeyFile does not exist"; $problems++ }
    $address = Get-NetIPAddress -IPAddress $BindAddress -ErrorAction SilentlyContinue
    if ($address) { Report 'ok' 'bind address' "$BindAddress on '$($address.InterfaceAlias)'" }
    else { Report 'FAIL' 'bind address' "$BindAddress is not an address of this host (VMnet8 adapter disabled?)"; $problems++ }
    $listeners = @(Get-Listeners)
    $supervisor = Get-Supervisor
    $state = Read-State
    if ($listeners.Count -eq 0) { Report 'ok' 'local port' "${BindAddress}:$LocalPort is free" }
    elseif ($supervisor -and $state -and $state.sshPid -and @($listeners | Where-Object { $_.OwningProcess -eq $state.sshPid }).Count -gt 0) {
        Report 'ok' 'local port' ('in use by this tunnel: ' + (Describe-Listener $listeners[0]))
    } else {
        Report 'WARN' 'local port' ('in use by another process: ' + (($listeners | ForEach-Object { Describe-Listener $_ }) -join '; ') +
                                    '. Stop it (for example a manually started ssh) before -Action Start.')
    }
    if (Test-TcpPort $VmHost $SshPort) { Report 'ok' 'VM SSH port' "${VmHost}:$SshPort accepts TCP connections" }
    else { Report 'FAIL' 'VM SSH port' "${VmHost}:$SshPort not reachable (VM off, wrong address, or sshd stopped)"; $problems++ }
    $keygen = Get-Command ssh-keygen.exe -ErrorAction SilentlyContinue
    $knownHosts = Join-Path $env:USERPROFILE '.ssh\known_hosts'
    $lookup = if ($HostKeyAlias) { $HostKeyAlias } elseif ($SshPort -ne 22) { "[$VmHost]:$SshPort" } else { $VmHost }
    if ($keygen -and (Test-Path -LiteralPath $knownHosts)) {
        & $keygen.Source -F $lookup -f $knownHosts *> $null
        if ($LASTEXITCODE -eq 0) { Report 'ok' 'host key' "$lookup is in known_hosts (strict checking will verify it)" }
        else {
            Report 'FAIL' 'host key' ("$lookup is not in known_hosts. Connect once by hand and compare the fingerprint " +
                                      'with ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub on the VM (docs/lab/wazuh-tunnel-windows.md).')
            $problems++
        }
    } else { Report 'WARN' 'host key' 'known_hosts or ssh-keygen not found; strict host-key checking will refuse to connect' }
    if (Test-Path -LiteralPath $LabConfig) {
        $urls = Select-String -LiteralPath $LabConfig -Pattern '^\s+url:\s*(https://\S+)' | ForEach-Object { $_.Matches[0].Groups[1].Value }
        $expected = "https://${BindAddress}:$LocalPort"
        if ($urls -contains $expected) { Report 'ok' 'lab config' "config\socmation.lab.yaml uses $expected" }
        else { Report 'WARN' 'lab config' ("config\socmation.lab.yaml Indexer url is '" + ($urls -join ', ') + "', not $expected") }
    }
    if ($supervisor) { Report 'ok' 'supervisor' "running (pid $($supervisor.Id))" }
    elseif ((Test-LockHeld 'state') -or (Test-LockHeld 'port')) { Report 'WARN' 'supervisor' 'a supervisor holds this tunnel''s lock but is not recorded in state.json' }
    else { Report 'info' 'supervisor' 'not running' }
    $script:CheckProblems = $problems
    if ($problems) { Write-Output "$problems problem(s) found. Nothing was changed." }
    else { Write-Output 'Preflight passed. Nothing was changed.' }
}

function Invoke-Start {
    Assert-Settings
    $null = Get-SshExe
    if (-not (Test-Path -LiteralPath $KeyFile)) { throw "Private key $KeyFile does not exist." }
    $supervisor = Get-Supervisor
    if ($supervisor) { Write-Output "Already running (supervisor pid $($supervisor.Id))."; Show-Status; return }
    foreach ($kind in @('state', 'port')) {
        if (Test-LockHeld $kind) {
            Write-Output ("Already running: another supervisor holds the {0} lock for this tunnel. See -Action Status." -f $kind)
            return
        }
    }
    if (-not (Test-BindAddress)) { throw "$BindAddress is not an address of this host (VMware VMnet8 adapter disabled?)." }
    $listeners = @(Get-Listeners)
    if ($listeners.Count -gt 0) {
        throw ('Port already in use: ' + (($listeners | ForEach-Object { Describe-Listener $_ }) -join '; ') +
               '. Stop that process first (for example a manually started ssh window).')
    }
    New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
    $shell = (Get-Process -Id $PID).Path
    Start-Process -FilePath $shell -ArgumentList (Get-RunArguments $true) -WindowStyle Hidden | Out-Null
    Write-Output "Supervisor starting; waiting up to 25 s for the tunnel on ${BindAddress}:$LocalPort ..."
    for ($i = 0; $i -lt 25; $i++) {
        Start-Sleep -Seconds 1
        $state = Read-State
        if ($state -and $state.sshPid -and @(Get-Listeners | Where-Object { $_.OwningProcess -eq $state.sshPid }).Count -gt 0) {
            Write-Output "Tunnel up: ${BindAddress}:$LocalPort -> ${RemoteHost}:$RemotePort on $VmHost (ssh pid $($state.sshPid))."
            return
        }
    }
    Write-Output 'The tunnel is not up yet. The supervisor keeps retrying in the background; last log lines:'
    if (Test-Path -LiteralPath $LogFile) { Get-Content -LiteralPath $LogFile -Tail 5 }
}

function Invoke-Stop {
    $supervisor = Get-Supervisor
    $state = Read-State
    # The supervisor that owns this state directory holds its lock and watches its stop flag, so the flag reaches
    # the real supervisor even if state.json is missing or stale.
    $held = Test-LockHeld 'state'
    if (-not $supervisor -and -not $held) {
        if ($state -and $state.sshPid -and (Test-OurSsh $state.sshPid $state.forward)) {
            Stop-Process -Id $state.sshPid -Force -ErrorAction SilentlyContinue
            Write-TunnelLog "stopped orphaned ssh (pid $($state.sshPid))"
        }
        Remove-Item -LiteralPath $StateFile, $StopFlag -ErrorAction SilentlyContinue
        Write-Output 'The tunnel supervisor is not running.'
        return
    }
    New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
    New-Item -ItemType File -Force -Path $StopFlag | Out-Null
    Write-TunnelLog 'stop requested'
    $deadline = (Get-Date).AddSeconds(15)
    $stopped = $false
    while ((Get-Date) -lt $deadline) {
        $exited = (-not $supervisor) -or $supervisor.HasExited
        if ($exited -and -not (Test-LockHeld 'state')) { $stopped = $true; break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $stopped) {
        if ($supervisor -and -not $supervisor.HasExited) {
            # verified by Get-Supervisor: the recorded pid runs this script with -Action Run
            Stop-Process -Id $supervisor.Id -Force -ErrorAction SilentlyContinue
            if ($state -and $state.sshPid -and (Test-OurSsh $state.sshPid $state.forward)) {
                Stop-Process -Id $state.sshPid -Force -ErrorAction SilentlyContinue
            }
            Remove-Item -LiteralPath $StateFile -ErrorAction SilentlyContinue
            Write-TunnelLog 'supervisor did not stop in 15 s; terminated'
        } else {
            Remove-Item -LiteralPath $StopFlag -ErrorAction SilentlyContinue
            Write-Output ('A supervisor holds this tunnel''s lock but did not stop and is not recorded in state.json; ' +
                          'nothing was terminated. Find it with: Get-CimInstance Win32_Process | Where-Object CommandLine ' +
                          '-match "socmation-tunnel.ps1.*-Action Run"')
            return
        }
    }
    Remove-Item -LiteralPath $StopFlag -ErrorAction SilentlyContinue
    Write-Output 'Tunnel stopped.'
}

function Show-Status {
    $supervisor = Get-Supervisor
    $state = Read-State
    Write-Output ('Forward      : {0} (VM {1})' -f $Forward, $(if ($VmHost) { "$User@${VmHost}:$SshPort" } else { 'not set' }))
    $lockText = if ($supervisor) { 'held by this supervisor' } elseif (Test-LockHeld 'state') { 'HELD by a supervisor not recorded in state.json' } else { 'free' }
    Write-Output ('Supervisor   : {0}' -f $(if ($supervisor) { "running (pid $($supervisor.Id), since $($state.startedAt))" } else { 'not running' }))
    Write-Output ('Lock         : {0}' -f $lockText)
    $sshText = 'not running'
    if ($state -and $state.sshPid -and (Get-Process -Id $state.sshPid -ErrorAction SilentlyContinue)) { $sshText = "running (pid $($state.sshPid))" }
    Write-Output ('ssh          : {0}' -f $sshText)
    $listeners = @(Get-Listeners)
    if ($listeners.Count -eq 0) { Write-Output ("Listener     : nothing listening on {0}:{1}" -f $BindAddress, $LocalPort) }
    foreach ($listener in $listeners) {
        $ours = $state -and $state.sshPid -eq $listener.OwningProcess
        Write-Output ('Listener     : {0}{1}' -f (Describe-Listener $listener), $(if ($ours) { ' [this tunnel]' } else { ' [not managed by this script]' }))
    }
    if ($listeners.Count -gt 0) {
        Write-Output ('Local TCP    : {0}' -f $(if (Test-TcpPort $BindAddress $LocalPort 2000) { 'connects' } else { 'does not connect' }))
    }
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Write-Output ('Logon task   : {0}' -f $(if ($task) { "registered ($($task.State))" } else { 'not registered' }))
    Write-Output ('Log          : {0}' -f $LogFile)
    if (Test-Path -LiteralPath $LogFile) { Get-Content -LiteralPath $LogFile -Tail 8 | ForEach-Object { "  $_" } }
}

function Install-LogonTask {
    Assert-Settings
    $null = Get-SshExe
    # The VM address is read from the User environment variable at each start when one is set and -VmHost was not
    # given (so a changed VM address needs no new task); otherwise it is written into the task's arguments.
    $fromEnvironment = (-not $script:VmHostGiven) -and [Environment]::GetEnvironmentVariable('SOCMATION_TUNNEL_VM', 'User')
    $shell = (Get-Process -Id $PID).Path
    $arguments = Get-RunArguments (-not $fromEnvironment)
    $who = "$env:USERDOMAIN\$env:USERNAME"
    if (-not $script:Cmdlet.ShouldProcess("Task Scheduler, user $who", "Register '$TaskName': at logon run $shell $arguments")) { return }
    $action = New-ScheduledTaskAction -Execute $shell -Argument $arguments -WorkingDirectory (Split-Path -Parent $ScriptPath)
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $who
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
        -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    $principal = New-ScheduledTaskPrincipal -UserId $who -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal `
        -Description 'SOCmation lab: SSH tunnel to the Wazuh Indexer (scripts\lab\socmation-tunnel.ps1 -Action Run).' | Out-Null
    Write-Output "Registered '$TaskName' for $who (not elevated). It starts at your next logon; start it now with:"
    Write-Output "  Start-ScheduledTask -TaskName '$TaskName'"
}

function Uninstall-LogonTask {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $task) { Write-Output "Task '$TaskName' is not registered."; return }
    if (-not $script:Cmdlet.ShouldProcess("Task Scheduler", "Unregister '$TaskName' (the running tunnel is not stopped; use -Action Stop)")) { return }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Output "Unregistered '$TaskName'. A running tunnel keeps running until -Action Stop."
}

$script:VmHostGiven = $PSBoundParameters.ContainsKey('VmHost')
$script:Cmdlet = $PSCmdlet
$script:CheckProblems = 0
switch ($Action) {
    'Check' { Invoke-Check; if ($script:CheckProblems) { exit 1 } }
    'Start' { Invoke-Start }
    'Stop' { Invoke-Stop }
    'Status' { Show-Status }
    'Run' { Invoke-Supervisor }
    'InstallTask' { Install-LogonTask }
    'UninstallTask' { Uninstall-LogonTask }
}
