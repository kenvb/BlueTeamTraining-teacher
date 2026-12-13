# Scenario 04 — Persistence · Answer key & setup

**Assignment:** [`Assignments/04-staying-power-en.md`](../../Assignments/04-staying-power-en.md)
**ATT&CK:** T1136.001 (local account), T1543.003 (service), T1053.005 (scheduled
task), T1547.001 (Run key)
**Run from:** WS01 · **Admin:** **required (elevated)** · **Difficulty:** ★★★

---

## The story we're telling

The attacker now has local admin on the client and wants to make sure they keep
their access even after a reboot or a password change. They plant **four**
classic persistence mechanisms in quick succession:

1. A new **local account** `svc_helpdesk` — a backdoor login dressed up to look
   like an IT service account.
2. A new **Windows service** `WindowsUpdateHelper` that launches PowerShell.
3. A **scheduled task** `SystemHealthCheck`.
4. A **registry Run key** for autostart at logon.

Why this matters: each of these is a well-known autostart/persistence location
(ASEP). A SOC analyst should be able to spot "new account + new service + new
task + new run key, all from one host in one window" and recognise it as someone
digging in.

---

## How to run it

1. Copy `PurpleSharp.exe` and `playbook.json` to WS01.
2. **Elevated** PowerShell (Run as administrator) — account/service creation
   needs it:
   ```powershell
   cd C:\Lab
   .\PurpleSharp.exe /pb playbook.json
   ```
3. Note the timestamps. PurpleSharp cleans up by default (see Cleanup below).

---

## Answer key — what the telemetry looks like

Four distinct artifact trails, all on WS01, close together in time.

**1 — New local account (T1136.001)**
- Security **4720** (user account created) for `svc_helpdesk`.
- Often followed by **4722** (enabled), **4724** (password set), and possibly
  **4732** (added to a local group).

**2 — New service (T1543.003)**
- System log **7045** (a new service was installed): service name
  `WindowsUpdateHelper`, with a PowerShell binary path.
- Security **4697** (service installed) if you audit it.
- Sysmon **Event 1**: `services.exe` spawning `powershell.exe`.

**3 — Scheduled task (T1053.005)**
- Security **4698** (scheduled task created): `SystemHealthCheck`.
- Sysmon **Event 1**: `schtasks.exe` and/or a `svchost`/`taskeng` launch.
- Task Scheduler operational log **106** (task registered), if forwarded.

**4 — Registry Run key (T1547.001)**
- Sysmon **Event 13** (registry value set) under
  `...\Software\Microsoft\Windows\CurrentVersion\Run` (or `RunOnce`).

**Across all four:** Sysmon **Event 1** for `PurpleSharp.exe` as the common
parent / origin, under an **elevated** token.

### Splunk starter searches (adjust to your env)

New account creation:
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4720
| table _time, ComputerName, Account_Name, Account_Name
```

New service install:
```spl
index=* (source="WinEventLog:System" OR source="WinEventLog:Security") sourcetype=WinEventLog (EventCode=7045 OR EventCode=4697)
| table _time, ComputerName, Service_Name, Service_File_Name, Service_Start_Type
```

New scheduled task:
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4698
| table _time, ComputerName, TaskName, Account_Name
```

Run-key persistence via Sysmon:
```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13
  TargetObject="*\\CurrentVersion\\Run*"
| table _time, ComputerName, User, TargetObject, Details
```

Tie it together — multiple persistence events on one host in one window:
```spl
index=* sourcetype=WinEventLog (EventCode=4720 OR EventCode=7045 OR EventCode=4698
  OR (source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13 TargetObject="*\\CurrentVersion\\Run*"))
| stats values(EventCode) as events count by ComputerName
| where count > 2
```

### What you should have found

Now that the exercise is over, compare these against your own notes. You should have identified:

- **Multiple** persistence techniques planted together (not one isolated event).
- The specific artifacts: account `svc_helpdesk`, service `WindowsUpdateHelper`,
  task `SystemHealthCheck`, and a Run-key entry.
- That a service/task launching **PowerShell** is suspicious.
- The host (WS01), the elevated context, and the timeframe.

---

## Cleanup / reset — VERIFY AFTER EACH RUN

PurpleSharp removes these by default, but **confirm** on WS01 (elevated):

```powershell
Get-LocalUser svc_helpdesk -ErrorAction SilentlyContinue        # should be gone
Get-Service WindowsUpdateHelper -ErrorAction SilentlyContinue   # should be gone
Get-ScheduledTask SystemHealthCheck -ErrorAction SilentlyContinue # should be gone
Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"  # check for stray value
```

Manual removal if anything survived (e.g. you ran with `/nocleanup`):
```powershell
Remove-LocalUser svc_helpdesk
sc.exe delete WindowsUpdateHelper
Unregister-ScheduledTask -TaskName SystemHealthCheck -Confirm:$false
# Remove the stray Run value by name if present
```
