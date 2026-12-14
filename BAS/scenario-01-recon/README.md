# Scenario 01 — Hands-on-keyboard discovery · Answer key & setup

**Assignment:** [`Assignments/01-someone-looking-around-en.md`](../../Assignments/01-someone-looking-around-en.md)
**ATT&CK:** T1082, T1033, T1016, T1087.001/.002, T1069.002, T1018, T1046
**Run from:** WS01 · **Admin:** not required · **Difficulty:** ★★

---

## The story we're telling

Immediately after landing on the client, an attacker does what attackers do
first: they look around. Using only built-in Windows tooling they enumerate the
host, the current user and its privileges, the network config, local and domain
accounts, the membership of **Domain Admins / Enterprise Admins**, other
machines in the domain, and which network services are reachable. No exploit —
just a rapid burst of reconnaissance commands no normal user would run
back-to-back.

Why this matters: individually these commands are benign; the **pattern and
tempo** (whoami → net user → net group "Domain Admins" → nltest → port scan, all
in two minutes from one host) is the signal.

---

## How to run it

1. Copy `PurpleSharp.exe` and `playbook.json` to WS01.
2. Normal PowerShell (no elevation):
   ```powershell
   cd C:\Lab
   .\PurpleSharp.exe /pb playbook.json
   ```
3. Note the start/end timestamps for the student search window.

---

## Answer key — what the telemetry looks like

This scenario is almost entirely a **Sysmon process-creation story** on WS01,
with a couple of domain-side echoes.

**Sysmon (WS01) — Event 1 (process create):** a tight cluster of discovery
processes, many spawned from the same parent, including:
- `whoami.exe` (often `whoami /groups`, `whoami /priv`)
- `net.exe` / `net1.exe` with `user`, `group "Domain Admins"`,
  `group "Enterprise Admins" /domain`, `localgroup administrators`
- `nltest.exe` (e.g. `/dclist:`, `/domain_trusts`)
- `systeminfo.exe`, `ipconfig.exe /all`, `hostname.exe`
- `arp.exe`, `route.exe`, network/port discovery activity

**Sysmon (WS01) — Event 3 (network connect):** connections from the scanning
process to the enumerated ports (135, 139, 445, 3389, 1433) toward other hosts
= the T1046 service discovery.

**Security log (DC):** account/group enumeration via LDAP/SAMR may surface as
**4661** (handle to an AD object) or directory-service access events, depending
on your SACL/audit config. Don't rely on these being present unless you've
enabled object-access auditing — the Sysmon process story is the primary signal.

### Splunk starter searches (adjust to your env)

Burst of discovery binaries from one host/user:
```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
  (Image="*\\whoami.exe" OR Image="*\\net.exe" OR Image="*\\net1.exe"
   OR Image="*\\nltest.exe" OR Image="*\\systeminfo.exe" OR Image="*\\ipconfig.exe"
   OR Image="*\\hostname.exe" OR Image="*\\arp.exe" OR Image="*\\route.exe")
| stats count values(CommandLine) as commands min(_time) as first max(_time) as last
    by Computer, User, ParentImage
| sort - count
```

Sensitive group enumeration specifically:
```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
  CommandLine="*Domain Admins*" OR CommandLine="*Enterprise Admins*"
| table _time, Computer, User, ParentImage, CommandLine
```

Outbound scan to multiple ports from one process. This groups by destination
host, so each row is "process X hit N ports on host Y" — a *vertical* scan of one
target:
```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| stats dc(DestinationPort) as ports values(DestinationPort) as port_list by Computer, Image, DestinationIp
| where ports > 3
```

**Follow-up — just a counter.** The query above returns one row per target and
spills the whole port list back out, which is noisy. Pivot to the source process
and show *only the numbers* — total connections, distinct hosts, distinct ports —
one tidy row per process. This lands in Splunk's **Statistics** tab (no raw
events, no field dump), and the attacker's scanner leaps out as the row with big
counts:
```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| stats count as connections dc(DestinationIp) as hosts dc(DestinationPort) as ports
    by Computer, User, Image
| where hosts > 3 OR ports > 3
| sort - connections
```
How to read the pair: the **first** query answers *"which target got probed on
lots of ports?"* (vertical scan); this **counter** answers *"which single
process swept the network?"* (horizontal sweep) at a glance — one `Image`, high
`connections`, high `hosts`, high `ports`.

**Drill down** — once a process stands out, list every distinct connection with
how often it happened (add `Image="*\\<name>.exe"` with the real name to focus
on it):
```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| stats count by Computer, User, Image, DestinationIp, DestinationPort
| sort - count
```
Note the field is **`Computer`** on Sysmon events, not `ComputerName` — use the
wrong one in a `stats … by` and the search silently returns nothing.

### What you should have found

Now that the exercise is over, compare these against your own notes. You should have identified:

- A single host/user running a **chain** of discovery commands in a short window.
- The attacker's interest in **privileged groups** (Domain Admins / Enterprise
  Admins) and **domain controllers** (nltest) — i.e. they're mapping targets.
- The port-scan behaviour against internal hosts.
- Parent process / timeframe tying it all to one session.

---

## Cleanup / reset
Logs only — nothing to undo.
