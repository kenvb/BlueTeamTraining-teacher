# Scenario 06 — Conti-style full intrusion (capstone) · Answer key & setup

**Assignment:** [`Assignments/06-full-scale-intrusion-en.md`](../../Assignments/06-full-scale-intrusion-en.md)
**ATT&CK:** a full chain — Discovery (T1033/T1016/T1082/T1069/T1087.002/T1201/
T1018/T1135), Defense Evasion (T1562.001, T1564.002, T1055.002), Credential
Access (T1003.001), Lateral Movement (T1047), Persistence (T1136.001, T1053.005)
**Run from:** an operator console → **`win10-2`**, pivoting to the **DC** ·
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

- `labadmin` (the playbook's `username`) must be **local admin on `win10-2`**
  and have **admin on the DC** (for the WMI pivot). Adjust in `playbook.json`.
- **Sysmon on `win10-2`** (and the DC) — most of this chain is process /
  registry / image telemetry; without Sysmon on `win10-2` you lose the bulk of
  it.
- **Defender real-time protection ON** on `win10-2` for the tamper step to
  generate Defender events. (If `win10-2` has broad path exclusions, some steps
  run more cleanly but the AV-tamper telemetry is thinner.)

---

## How to run it

Remote playbook (`"type": "remote"`, `remote_host: "win10-2"`), five blocks that
run in order: Discovery → Defense Evasion → Credential Access → Lateral Movement
→ Persistence.

1. Put `PurpleSharp_x64.exe` and `playbook.json` on the **operator console**
   (not `win10-2`). Adjust `remote_host` / `domain` / `username` to your lab.
2. **Elevated** PowerShell:
   ```powershell
   cd C:\Lab
   .\PurpleSharp_x64.exe /pb playbook.json /v
   ```
   It prompts for the password. `/v` prints the remote log. **Note the overall
   start/end window** — this is the timeframe students reconstruct.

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

All host-side events are on **`win10-2`** unless noted. The simulator is the
disguised `Installer.exe` / `xy.exe` again — not the thing to investigate; the
story is in the behaviour.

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

**Reconstruct the timeline** — everything from `win10-2` and the DC in order:

```spl
index=* (source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
         OR (source="WinEventLog:Security" sourcetype=WinEventLog))
  (host="win10-2*" OR host="dc01*")
| sort _time
| table _time, host, source, EventCode, Image, CommandLine, Account_Name
```

**New backdoor admin + its group add:**

```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog (EventCode=4720 OR EventCode=4732)
| table _time, ComputerName, Account_Name, TargetUserName, Group_Name
```

**Hidden account (registry):**

```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13
  TargetObject="*\\Winlogon\\SpecialAccounts\\UserList*"
| table _time, Computer, TargetObject, Details
```

**LSASS access + the pivot to the DC** (reuse scenario-05 searches for Event 10
on the DC and the 4624 Type 3 logon).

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
