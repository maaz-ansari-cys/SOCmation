# Windows SSH tunnel to the Wazuh Indexer (lab)

> **Optional lab tool.** SOCmation does not need an SSH tunnel; use it only when the Indexer is reachable
> through SSH alone. `<WAZUH_VM_IP>` is your Wazuh host's SSH address. `192.168.32.1` and `19201` below are the
> script's built-in defaults (the lab's VMware VMnet8 host address and local port); override them with
> `-BindAddress` / `-LocalPort` or `SOCMATION_TUNNEL_BIND` / `SOCMATION_TUNNEL_PORT`. Focused tests:
> `powershell -NoProfile -File scripts\lab\tests\socmation-tunnel.tests.ps1`.


`scripts\lab\socmation-tunnel.ps1` keeps the lab SSH tunnel running in the background so no PowerShell window has
to stay open:

```
SOCmation (Docker) --> 192.168.32.1:19201 (Windows, VMnet8 only) --ssh -L--> Wazuh VM sshd --> 127.0.0.1:9200 (Indexer)
```

The Indexer stays loopback-only on the VM. The script changes nothing on the VM, in Windows Firewall, in VMware
networking, in Wazuh, or in SOCmation's TLS settings. SOCmation still verifies the Indexer certificate
(`tls.ca_file`, `tls.server_name: 127.0.0.1`) through the tunnel.

## Settings

| Setting | Default | Override |
|---|---|---|
| Wazuh VM address | none (required) | `-VmHost`, or the `SOCMATION_TUNNEL_VM` environment variable |
| Bind address (VMnet8) | `192.168.32.1` | `-BindAddress` or `SOCMATION_TUNNEL_BIND` |
| Local port | `19201` | `-LocalPort` or `SOCMATION_TUNNEL_PORT` |
| Remote Indexer | `127.0.0.1:9200` | `-RemoteHost`, `-RemotePort` |
| SSH account and port | `socmtunnel`, `22` | `-User`, `-SshPort` |
| Private key | `%USERPROFILE%\.ssh\socmation_wazuh_tunnel` | `-KeyFile` |
| Retry back-off cap | 120 s | `-RetryMaxSeconds` |
| State and logs | `%LOCALAPPDATA%\SOCmation\tunnel\` | `-StateDir` |

The SOCmation profile must point at the same address and port: `config\socmation.lab.yaml` uses
`url: https://192.168.32.1:19201`. `-Action Check` compares the two.

## How it behaves

* **Key only.** `BatchMode=yes`, password and keyboard-interactive authentication are off, so it never asks for
  or stores a password. The key file is used in place; its content is never read by the script.
* **Strict host key.** `StrictHostKeyChecking=yes`: the VM's host key must already be in
  `%USERPROFILE%\.ssh\known_hosts` from your first, verified manual connection. An unknown or changed host key
  stops the supervisor (logged as `fatal`); it is never accepted automatically. The same applies to
  `Permission denied` (key not authorized) and unprotected key files.
* **VMnet8 only.** The forward binds to `-BindAddress` only, never `0.0.0.0`; the script refuses `0.0.0.0`.
* **Port check.** Start refuses when something already listens on the port and names the process (for example
  a manually started `ssh`). The supervisor waits instead of fighting over the port.
* **Keepalive and reconnect.** `ServerAliveInterval=15`, `ServerAliveCountMax=3`, `TCPKeepAlive=yes`,
  `ExitOnForwardFailure=yes`, `ConnectTimeout=10`. A dead link ends ssh within about 45 s; the supervisor
  reconnects with back-off (5 s, doubling, capped at `-RetryMaxSeconds`). While the VM's SSH port is not
  reachable (VM off or booting) it waits and retries, so it recovers on its own when the VM comes up.
* **Logs.** `tunnel.log` records start, stop, waiting reasons, `tunnel up`, ssh exits with their error line,
  and reconnects, in UTC. ssh's own errors go to `ssh.log` (`LogLevel=ERROR`). No credentials exist to log.
  Each file is rotated at 1 MB (one `.1` copy).

A running tunnel shows that SSH works. Whether the Indexer answers through it is a separate question: use
`connector_cli test` or **Check for new logs** in the Command Center.

## Usage

Run from the project folder in PowerShell (Windows PowerShell 5.1 or PowerShell 7).

```powershell
# 1. Read-only preflight: nothing is started or changed (exit code 1 if something blocks)
.\scripts\lab\socmation-tunnel.ps1 -Action Check -VmHost <WAZUH_VM_IP>

# 2. Stop the manually started tunnel first, if one is still running (Ctrl+C in its window). Check shows it as
#    "in use by another process: ... ssh (pid N)".

# 3. Start in the background, see the status, stop
.\scripts\lab\socmation-tunnel.ps1 -Action Start -VmHost <WAZUH_VM_IP>
.\scripts\lab\socmation-tunnel.ps1 -Action Status
.\scripts\lab\socmation-tunnel.ps1 -Action Stop
```

To avoid typing the VM address each time (it can change; nothing in the shipped configuration hard-codes it):

```powershell
[Environment]::SetEnvironmentVariable('SOCMATION_TUNNEL_VM', '<WAZUH_VM_IP>', 'User')   # new shells see it
```

### First connection to a new VM address (host key)

If `Check` reports the host key as missing (new VM, or the VM got a new address), connect once by hand and
compare the fingerprint ssh shows with the one printed on the VM by
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Accept only if they match:

```powershell
ssh -i "$HOME\.ssh\socmation_wazuh_tunnel" -o IdentitiesOnly=yes socmtunnel@<vm-address>
# the account has no shell: after "yes" it prints a refusal and disconnects, which is expected
```

Optional: `-HostKeyAlias socmation-wazuh` stores and checks the key under a fixed name instead of the address,
so an address change does not need a new entry. The alias needs its own first verified connection
(`ssh -o HostKeyAlias=socmation-wazuh ...` as above).

## Optional: start at logon (Task Scheduler)

Nothing is registered unless you run this. `-WhatIf` shows exactly what would be registered; without it,
PowerShell asks for confirmation.

```powershell
.\scripts\lab\socmation-tunnel.ps1 -Action InstallTask -VmHost <WAZUH_VM_IP> -WhatIf    # preview only
.\scripts\lab\socmation-tunnel.ps1 -Action InstallTask -VmHost <WAZUH_VM_IP>            # asks to confirm
Start-ScheduledTask -TaskName 'SOCmation Wazuh tunnel'                                # start now instead of at next logon
.\scripts\lab\socmation-tunnel.ps1 -Action Status

# remove it again (a running tunnel keeps running until -Action Stop)
.\scripts\lab\socmation-tunnel.ps1 -Action UninstallTask
.\scripts\lab\socmation-tunnel.ps1 -Action Stop
```

The task runs as you, not elevated (`RunLevel Limited`), at your logon, with no time limit, ignoring a second
instance, and restarts up to 3 times if PowerShell itself fails. VM outages are handled inside the supervisor,
so the task does not need restarts for them. If you set `SOCMATION_TUNNEL_VM` as a User environment variable and
omit `-VmHost`, the task reads the address at each start; otherwise the address is written into the task.
Registering may need an elevated prompt on some systems; the task still runs as you without elevation.

## Checks that do not touch the VM

| Check | Command | Expected |
|---|---|---|
| Preflight | `-Action Check -VmHost <addr>` | all `ok`; `local port` is `WARN` while a manual ssh still holds it |
| Input safety | `-Action Check -VmHost '-oProxyCommand=x'` | `[FAIL] settings: Invalid -VmHost` |
| No all-interfaces bind | `-Action Start -VmHost <addr> -BindAddress 0.0.0.0` | refused |
| Port in use | start while the manual tunnel runs | refused, names `ssh (pid N)` |
| Supervisor life cycle without the VM | `-Action Start -VmHost 192.0.2.1 -LocalPort 19299 -StateDir $env:TEMP\tunnel-test`, then `Status`, then `Stop` with the same arguments | log shows `waiting: ... not reachable`, then `stop requested`, `supervisor stopped` (192.0.2.1 is a reserved test address) |
| Task preview | `-Action InstallTask -VmHost <addr> -WhatIf` | prints the task; `Get-ScheduledTask` finds nothing |
| Listener scope | `Get-NetTCPConnection -State Listen -LocalPort 19201` | only `192.168.32.1`, owned by `ssh` |

## Troubleshooting

| Log or status says | Meaning |
|---|---|
| `waiting: address 192.168.32.1 is not present` | the VMware VMnet8 adapter is disabled or has another address |
| `waiting: port in use` | another process (often a manual ssh) holds the port |
| `waiting: Wazuh VM ...:22 is not reachable` | VM off, booting, or a different address |
| `fatal ... Host key verification failed` | host key unknown or changed: verify it (section above) |
| `fatal ... Permission denied` | the key is not in `~socmtunnel/.ssh/authorized_keys` on the VM |
| `tunnel up`, but SOCmation reports a timeout | SSH is fine; the Indexer on the VM is not answering (check `systemctl status wazuh-indexer` on the VM) |
