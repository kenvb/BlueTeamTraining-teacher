# Scenario 06 — Conti-style full intrusion (capstone) · Answer key & setup

**Assignment:** [`Assignments/06-full-scale-intrusion-en.md`](../../Assignments/06-full-scale-intrusion-en.md)
**ATT&CK:** a full chain — Discovery (T1033/T1016/T1082/T1069/T1087.002/T1201/
T1018/T1135), Defense Evasion (T1562.001, T1564.002, T1055.002), Credential
Access (T1003.001), Lateral Movement (T1047), Persistence (T1136.001, T1053.005)
**Run from:** **`win10-2`** (locally), pivoting to the **DC** ·
**Admin:** **required** · **Difficulty:** ★★★★★

---

## The story we're telling

This is the capstone: one continuous intrusion, not a single technique. It's a
lab-adapted version of PurpleSharp's [Conti ransomware emulation
playbook](https://github.com/mvelazc0/PurpleTeamPlaybook/tree/main/Emulation%20Playbooks/Conti),
trimmed to what runs on this lab (the original also downloads `adfind` /
`procdump` / `psexec` from a payload server and PsExecs to several hosts — those
steps are dropped). On patient-zero workstation `win10-2` the attacker walks the
whole chain:

1. **Discovery** — enumerates the host, the domain, privileged groups, the DCs
   and shares.
2. **Defense evasion** — tampers with AV (T1562.001), creates and **hides** a
   backdoor admin from the logon screen (T1564.002), and **injects into
   `explorer.exe`** (T1055.002).
3. **Credential access** — **dumps LSASS** (T1003.001).
4. **Lateral movement** — **WMI remote execution to the DC** (T1047).
5. **Persistence** — a new local admin **`OldAdmin`** and a scheduled task
   **`Update`**.

The skill being taught is **reconstruction**: students piece the individual
techniques they've already met into one timeline and tell the story end to end.

---

## Prerequisites

- Run it **logged on to `win10-2` as `labadmin`** (or any account that is
  **local admin on `win10-2`** and has **admin on the DC** for the WMI pivot).
- **Sysmon on `win10-2`** (and the DC) — most of this chain is process /
  registry / image telemetry; without Sysmon on `win10-2` you lose the bulk of
  it.
- **Defender real-time protection ON** on `win10-2` for the tamper step to
  generate Defender events. (If `win10-2` has broad path exclusions, some steps
  run more cleanly but the AV-tamper telemetry is thinner.)

---

## How to run it

Local playbook (`"type": "local"`), five blocks that run in order on `win10-2`:
Discovery → Defense Evasion → Credential Access → Lateral Movement →
Persistence. This matches the structure of the upstream Conti playbooks, which
are all `type: local`.

1. On **`win10-2`**, logged on as `labadmin`, put `PurpleSharp_x64.exe` and
   `playbook.json` in `C:\Lab`.
2. **Elevated** PowerShell:
   ```powershell
   cd C:\Lab
   .\PurpleSharp_x64.exe /pb playbook.json /v
   ```
   `/v` prints each task as it runs — **watch it for steps that fail** (a blocked
   API, the missing `2.dll` payload). **Note the overall start/end window** —
   this is the timeframe students reconstruct.

> **Expect some steps to fail or be blocked** (LSASS access, injection, AV
> tamper all depend on Defender/Credential Guard state on Server 2025 / Win 11).
> A blocked step still generates useful telemetry — the *attempt* and often a
> Defender/ASR block event. Run it once and see what your lab actually produces
> before finalising the brief; don't promise students an event you didn't get.

> **Lateral Movement fallback.** PurpleSharp's remote exec to the **DC** (the
> T1047 block) can be unreliable. If that step doesn't land, run
> [`Invoke-DcPivot.ps1`](Invoke-DcPivot.ps1) **on `win10-2`** to reproduce the
> win10-2 → DC hop by hand over native WinRM (the scenario 5 technique). It
> produces the DC-side telemetry below reliably.

---

## Answer key — the chain, phase by phase

All host-side events are on **`win10-2`** unless noted. Run locally, the
simulator is just `PurpleSharp_x64.exe` executing the techniques — not the thing
to investigate; the story is in the behaviour it produces.

**1 · Discovery** — Sysmon **Event 1** burst: `whoami`, `ipconfig`,
`systeminfo`, `net` (incl. `net config workstation`, `net group "Domain Admins"`),
`nltest /dclist:`, `net view` / share enumeration — the same hands-on-keyboard
pattern as scenario 1, as the opening move.

**2 · Defense evasion**
- **T1562.001** — AV tamper: a **Defender** event in
  `Microsoft-Windows-Windows Defender/Operational` (e.g. **5001** real-time
  protection disabled, or a 5007 config change), and/or a Sysmon **Event 1** for
  the tampering command.
- **T1564.002** — Sysmon **Event 13** (registry set) under
  `…\Winlogon\SpecialAccounts\UserList` with value `OldAdmin = 0` — hiding that
  account from the logon screen. A classic, high-signal persistence/evasion IOC.
- **T1055.002** — process injection into **`explorer.exe`**: Sysmon **Event 8**
  (CreateRemoteThread) targeting explorer, and/or **Event 10** (process access)
  with inject-capable rights.

**3 · Credential access**
- **T1003.001** — **LSASS access**: Sysmon **Event 10** with `TargetImage`
  ending `\lsass.exe` and `GrantedAccess` like `0x1010`/`0x1410`; possibly a
  Sysmon **Event 11** writing an `lsass`-like dump file. If blocked, a Defender/
  ASR block event instead.

**4 · Lateral movement**
- **T1047** — WMI remote exec from `win10-2` to the **DC**. On the **DC**:
  **4624 Type 3** logon from `win10-2`'s address, and Sysmon **Event 1** with
  `ParentImage` = `WmiPrvSE.exe` launching the payload (`rundll32.exe …`). This
  is the pivot — the one phase whose evidence is on the DC, not `win10-2`.
- If you used the [`Invoke-DcPivot.ps1`](Invoke-DcPivot.ps1) fallback instead,
  the DC-side evidence is the **scenario 5** set: **4624 Type 3** from
  `win10-2`, Sysmon **Event 8** from `wsmprovhost.exe`, and the **Defender
  `HackTool:Win32/DumpLsass.H`** detection (events 1116/1117) when it reaches the
  LSASS dump. See scenario 5's answer key for the full breakdown.

**5 · Persistence**
- **T1136.001** — **4720** (user created) for **`OldAdmin`**, then **4732**
  (added to Administrators) from the `net localgroup` command.
- **T1053.005** — **4698** (scheduled task created) for task **`Update`**, whose
  action runs `rundll32.exe …\2.dll` — a task launching rundll32 against a DLL is
  the tell.

### Splunk starter searches (confirm fields against one real event first)

This scenario hasn't been fully verified against live events yet, so **run it
once and confirm field names** — the per-phase searches below reuse the verified
queries from scenarios 1, 4 and 5. Remember: Sysmon events use **`Computer`**,
Security/Defender events use **`ComputerName`**, and a search mixing both uses
**`host`**. Hostnames (`win10-2`, `dc01`) are examples — adjust to your lab.

**Start here — reconstruct the whole timeline** (everything from `win10-2` and
the DC, in order; this is the query the whole exercise hangs on):

```spl
index=* (source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
         OR (source="WinEventLog:Security" sourcetype=WinEventLog)
         OR (source="WinEventLog:Microsoft-Windows-Windows Defender/Operational" sourcetype=WinEventLog))
  (host="win10-2*" OR host="dc01*")
| sort _time
| table _time, host, source, EventCode, Image, CommandLine, Account_Name
```

---

**Phase 1 · Discovery** — the same hands-on-keyboard burst as scenario 1, scoped
to `win10-2`:

```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
  Computer="win10-2*"
  (Image="*\\whoami.exe" OR Image="*\\net.exe" OR Image="*\\net1.exe"
   OR Image="*\\nltest.exe" OR Image="*\\systeminfo.exe" OR Image="*\\ipconfig.exe"
   OR Image="*\\hostname.exe" OR Image="*\\arp.exe" OR Image="*\\whoami.exe")
| stats count values(CommandLine) as commands min(_time) as first max(_time) as last
    by Computer, User, ParentImage
| sort - count
```

Sensitive-group enumeration specifically (the attacker's interest in admins/DCs):

```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
  Computer="win10-2*"
  (CommandLine="*Domain Admins*" OR CommandLine="*Enterprise Admins*" OR CommandLine="*dclist*")
| table _time, Computer, User, ParentImage, CommandLine
```

---

**Phase 2 · Defense evasion** — three distinct tells.

AV tamper (Defender's own log; confirm the EventCodes your lab emits — 5001 =
real-time protection disabled, 5007 = setting changed):

```spl
index=* source="WinEventLog:Microsoft-Windows-Windows Defender/Operational" sourcetype=WinEventLog
  ComputerName="win10-2*" (EventCode=5001 OR EventCode=5007 OR EventCode=5004 OR EventCode=5010 OR EventCode=5012)
| table _time, ComputerName, EventCode, Message
```

Hidden backdoor account — registry write under `SpecialAccounts\UserList`
(value `OldAdmin = 0` hides it from the logon screen):

```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13
  Computer="win10-2*" TargetObject="*\\Winlogon\\SpecialAccounts\\UserList*"
| table _time, Computer, Image, TargetObject, Details
```

Injection into `explorer.exe` — Sysmon CreateRemoteThread (Event 8) or process
access (Event 10) targeting explorer; your sysmon-modular config tags injection
with `RuleName` = `technique_id=T1055`:

```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
  Computer="win10-2*" (EventCode=8 OR EventCode=10) TargetImage="*\\explorer.exe"
| table _time, Computer, EventCode, SourceImage, TargetImage, GrantedAccess, RuleName, SourceUser
```

---

**Phase 3 · Credential access** — the LSASS dump (scenario 5 technique). The
handle/dump may be absent if Defender blocks it; then the Defender detection is
the signal:

```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
  Computer="win10-2*" ((EventCode=10 TargetImage="*\\lsass.exe") OR (EventCode=11 TargetFilename="*\\lsass.dmp"))
| table _time, Computer, EventCode, SourceImage, GrantedAccess, TargetFilename
```

```spl
index=* source="WinEventLog:Microsoft-Windows-Windows Defender/Operational" sourcetype=WinEventLog
  ComputerName="win10-2*" EventCode IN (1116,1117)
| table _time, ComputerName, EventCode, signature, Severity, Category, Action, Path
```

---

**Phase 4 · Lateral movement to the DC** — the one phase whose evidence is on
the **DC**. For the T1047 WMI path, look for the pivot logon + `WmiPrvSE`
spawning the payload:

```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4624 Logon_Type=3
  ComputerName="dc01*" NOT Account_Name="*$" NOT Account_Name="ANONYMOUS LOGON"
| stats count min(_time) as first max(_time) as last by Account_Name, Source_Network_Address
| sort + count
```

```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
  Computer="dc01*" ParentImage="*\\WmiPrvSE.exe"
| table _time, Computer, ParentImage, Image, CommandLine, User
```

If you used the [`Invoke-DcPivot.ps1`](Invoke-DcPivot.ps1) fallback, the DC-side
evidence is the scenario-5 set instead — the WinRM host spinning up remote
threads, plus the Defender LSASS-dump detection:

```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
  Computer="dc01*" (EventCode=8 OR (EventCode=1 ParentImage="*\\wsmprovhost.exe"))
| table _time, Computer, EventCode, SourceImage, SourceUser, ParentImage, Image, RuleName
```

```spl
index=* source="WinEventLog:Microsoft-Windows-Windows Defender/Operational" sourcetype=WinEventLog
  ComputerName="dc01*" EventCode IN (1116,1117)
| table _time, ComputerName, EventCode, signature, Severity, Path
```

---

**Phase 5 · Persistence** — the backdoor admin and the scheduled task left
behind.

New account `OldAdmin` created, then added to Administrators (4720 then 4732;
on first run, confirm which field holds the new account vs. the group — the
Windows TA often puts both subject and target in a multivalue `Account_Name`):

```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog (EventCode=4720 OR EventCode=4732)
  ComputerName="win10-2*"
| table _time, ComputerName, EventCode, Account_Name, Group_Name
```

Scheduled task `Update` created, its action running `rundll32` against a DLL:

```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4698
  ComputerName="win10-2*"
| table _time, ComputerName, TaskName, Account_Name
```

```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
  Computer="win10-2*" Image="*\\rundll32.exe" CommandLine="*.dll*"
| table _time, Computer, ParentImage, Image, CommandLine, User
```

### What you should have found

Now that the exercise is over, compare these against your own notes. You should have identified:

- That this is **one intrusion with multiple stages**, not separate incidents —
  and the **order**: look around → weaken defences → steal credentials → reach
  the DC → dig in.
- The **discovery burst** at the start (host + domain + privileged groups + DCs).
- **Defender being tampered with**, a **hidden admin account**, and **injection
  into `explorer.exe`**.
- An attempt to **dump LSASS**.
- The **pivot to the DC over WMI** (network logon from `win10-2`, `WmiPrvSE`
  spawning a payload).
- The persistence left behind: the **`OldAdmin`** admin account and the
  **`Update`** scheduled task running rundll32.
- A rough **timeline** tying it together and the **patient-zero host** (`win10-2`).

---

## Cleanup / reset — VERIFY AFTER EACH RUN

On `win10-2` (elevated):

```powershell
Remove-LocalUser OldAdmin -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName Update -Confirm:$false -ErrorAction SilentlyContinue
# Un-hide the account entry if it was written
Remove-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList" -Name OldAdmin -ErrorAction SilentlyContinue
# Re-enable Defender real-time protection if the tamper step turned it off
Set-MpPreference -DisableRealtimeMonitoring $false
Get-ChildItem C:\Windows\Temp\Installer.exe -ErrorAction SilentlyContinue   # helper should be gone
```

The explorer injection clears on the next **reboot** of `win10-2`. No real
credentials leave the lab — T1003.001 only generates the LSASS-access telemetry.
