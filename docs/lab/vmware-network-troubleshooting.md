# VMware network modes and troubleshooting

NAT, Bridged and Host-only are deployment choices, not SOCmation requirements. SOCmation needs only an
address that is reachable from where it runs and a certificate it can verify.

| Mode | VM address seen by the Windows host | Notes |
|---|---|---|
| NAT (`VMnet8`) | private VMnet8 subnet (for example `192.168.<n>.0/24`; the host side is usually `.1`) | reachable from the host and usually from Docker Desktop containers; not from other machines |
| Host-only (`VMnet1`) | private VMnet1 subnet | host-only; same container behaviour as NAT |
| Bridged | an address on the physical LAN | reachable from other machines too; the LAN must be trusted |
| Custom / routed | whatever is routed | works if routed and not filtered |

The NAT address is assigned by VMware DHCP and can change. Use a DHCP reservation, a static address in the VM,
or a hosts-file name, and only change `url` in the profile when it changes; nothing else depends on it.

## Wazuh all-in-one defaults that matter

* The Indexer listens on `127.0.0.1:9200` only. From outside the VM it is unreachable by design. Two
  controlled options, both changing the Wazuh host (agree them with its operator first):
  1. **SSH tunnel** (recommended): the Indexer stays loopback-only. Needs an SSH server on the VM.
  2. **Bind the Indexer to the VM address** (`network.host` in `/etc/wazuh-indexer/opensearch.yml`) and allow
     9200 only from the host side of the virtual network (the host's VMnet8 address for NAT) in the VM firewall.
     Never bind to all interfaces of a bridged VM without a firewall rule.
* Certificates name `127.0.0.1` (Indexer, Dashboard) and `localhost` (API). Use `tls.server_name`.

## Symptom to cause

| `connector_cli test` says | Likely cause | Check |
|---|---|---|
| DNS fail | wrong name | `Resolve-DnsName <host>` |
| TCP fail, connection refused | service bound to loopback, wrong port, or tunnel not running | `ss -ltnp` on the VM; is the tunnel up? |
| TCP fail, timed out | firewall, wrong subnet, VM off, VMware network service stopped | `Test-NetConnection <ip> -Port <port>`; `ufw status` |
| `tls_error` ... does not name this host | certificate name differs from URL host | set `tls.server_name` |
| `tls_error` ... self-signed / local issuer | CA not trusted | set `tls.ca_file` to the root CA |
| `config_error` ... not JSON / redirect | URL points at the Dashboard (443) instead of the Indexer (9200) | port |
| `auth_failed` 401 | wrong user or password, or secret not set | `SOCMATION_<name>` |
| `auth_failed` 403 missing permission X | role lacks X | docs/wazuh-least-privilege.md |
| connected, no alerts | nothing indexed yet, or outside `initial_lookback_hours` | Dashboard > Discover |
| `delayed` | no new alerts recently, or the VM clock is wrong | `timedatectl` on the VM |
