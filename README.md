# SMBScout

A Windows (Winsock) command-line tool that discovers a remote host's **computer name**, **domain**, and **OS version** by speaking raw SMB2 on TCP/445 — without ever authenticating. It can target a single IP, a CIDR subnet, or an IP range, making it useful for quick asset discovery across a network.

## How It Works

SMB2's authentication handshake leaks identity information before any credentials are exchanged. The tool takes advantage of that by starting — but never finishing — an NTLM login.

```mermaid
sequenceDiagram
    participant C as Tool (Client)
    participant S as Target :445

    C->>S: TCP connect
    C->>S: SMB2 NEGOTIATE request
    S-->>C: NEGOTIATE response (dialect chosen)

    C->>S: SMB2 SESSION_SETUP request<br/>(NTLMSSP NEGOTIATE, no credentials)
    S-->>C: STATUS_MORE_PROCESSING_REQUIRED<br/>+ NTLMSSP CHALLENGE

    Note over C: Parse CHALLENGE message:<br/>- TargetInfo AV_PAIRs → computer name / domain<br/>- Version field → OS major.minor.build

    Note over C: Auth message is never sent —<br/>no credentials needed, no session established

    C->>S: Close connection
```

Steps in short:

1. Connect and send an SMB2 `NEGOTIATE` request.
2. Send an SMB2 `SESSION_SETUP` request carrying an NTLMSSP `NEGOTIATE` message, with `NTLMSSP_NEGOTIATE_VERSION` set so the server discloses its OS build.
3. The server replies with `STATUS_MORE_PROCESSING_REQUIRED` and an NTLMSSP `CHALLENGE`. Its `TargetInfo` AV_PAIRs carry the NetBIOS/DNS computer name and domain; its `Version` field (if present) carries the OS major/minor/build.
4. The tool **stops there** — it never sends the final NTLM auth message, so no credentials are required and no session is actually established. It's a read-only protocol probe, not a login attempt.

OS build numbers are mapped to friendly names (e.g. build `19045` → "Windows 10 (22H2)") using the same public table tools like nmap's `smb-os-discovery` rely on, since Windows 10, Windows 11, and several Server releases all report NT version `10.0` and are only distinguishable by build.

## Usage

### Syntax

```
SMBScout.exe <target> [--timeout <ms>] [--delay <ms>]
```

### Parameters

| Parameter | Description | Example |
|---|---|---|
| `<target>` | Single IP, CIDR subnet, or last-octet range | `192.168.1.10`, `192.168.1.0/24`, `192.168.1.10-15` |

### Options

| Flag | Description | Default |
|---|---|---|
| `--timeout <ms>` | Connect/recv timeout per host | `5000` |
| `--delay <ms>` | Pause between hosts (avoids flooding a network or tripping IDS/rate limits) | `0` |

A scan is capped at 65,536 hosts (a `/16`) as a safety limit — narrow your target if you exceed it.

### Examples

```
SMBScout.exe 192.168.1.0/24 --timeout 2000 --delay 250
SMBScout.exe 192.168.1.10-20
SMBScout.exe 10.0.0.5
```

### Sample Output

```
Scanning 254 host(s), timeout=2000ms, delay=250ms

[192.168.1.10]
    NetBIOS computer name: FILESERVER01
    DNS computer name:     fileserver01.corp.local
    NetBIOS domain:        CORP
    DNS domain:            corp.local
    OS version:            10.0 build 20348  (Windows Server 2022)
[192.168.1.11] connect failed, WSAError=10061
[192.168.1.12] no computer name in response
```

Per-host failures (unreachable host, connection refused, timeout, non-SMB service on port 445, etc.) are reported inline and don't stop the rest of the scan.

## Limitations
- Currently single-threaded; hosts are scanned sequentially. Large ranges may therefore take longer to complete, especially when using long timeouts or scan delays. Multi-threaded scanning is not yet supported.
- Windows-only (uses Winsock / `winsock2.h`).
- IPv4 targets only.
- Only reports what the server voluntarily discloses in the NTLM challenge; hardened configurations may omit the `Version` field or refuse NTLM negotiation (e.g. required SMB signing/encryption, Kerberos-only auth), leaving the OS version or computer name unavailable.
- No IPv6 support, no SMB1 fallback, no Kerberos path — intentionally a minimal, single-purpose probe rather than a full SMB client.
- Intended for authorized network inventory / assessment use only; scanning hosts or networks you don't own or have explicit permission to test may be illegal in your jurisdiction.

## TODO

- [ ] Add multi-threaded scanning to improve performance on large target ranges.
- [ ] Add IPv6 support.
- [ ] Export scan results to CSV and JSON.
- [ ] Improve OS build detection as new Windows releases become available.
- [ ] Add optional hostname resolution (reverse DNS).
- [ ] Add progress indicator and scan statistics.