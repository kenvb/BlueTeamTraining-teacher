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
process toward other hosts = the T1046 service discovery. **Expect this to be
thin.** The playbook probes 135, 139, 445, 3389 and 1433, but Sysmon only logs
connections that actually succeed: probes to closed ports leave no Event 3. On a
small lab network that's usually just one or two ports on one or two hosts, and
the sysmon-modular config filters some network events too. So the scan is
corroboration, not the headline — the process-creation burst above is the main
evidence.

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

Network side: which process connected to which hosts and ports. Rank the
processes instead of filtering on a threshold — in this lab the scanner's
numbers are small (see above), so a cut-off like `where ports > 3` hides it:

```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| stats count as connections dc(DestinationIp) as hosts dc(DestinationPort) as ports
    by Computer, User, Image
| sort - ports, - hosts
```

This is a pure counter (Statistics tab, one row per process). Look for an
unusual `Image` near the top — one that connects to several ports or hosts
around the same time as the discovery commands. On a busy real network you
*would* add a threshold such as `| where hosts > 3 OR ports > 3`, because a real
scan of many hosts produces big numbers.

Per-target view — the same data, one row per process and destination host, with
the ports it touched:

```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| stats dc(DestinationPort) as ports values(DestinationPort) as port_list by Computer, Image, DestinationIp
| sort - ports
```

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
- Some network probing from the same session (small in this lab — see the
  Event 3 note).
- Parent process / timeframe tying it all to one session.

---

## Cleanup / reset
Logs only — nothing to undo.
