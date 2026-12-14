# BAS — Breach & Attack Simulation (teacher side)

This folder holds everything needed to generate the telemetry for each exercise.
It's written for the instructor, but it's also the **answer key**: hold it back
while an exercise is running, then share it with students afterwards so they can
check their work and see how the attack was set up behind the curtain.

The simulations are produced with [PurpleSharp](https://www.purplesharp.com/).
PurpleSharp does **not** perform real attacks: it generates authentic Windows
event logs and process telemetry by running benign actions that *look like*
attacker behaviour. Nothing here exploits a vulnerability, moves real data, or
leaves a real backdoor. The only lasting artifacts are the ones each scenario's
cleanup section tells you to remove (a test account, a service, a task).

---

## Lab reference

| Role            | Hostname (edit to match yours) | OS                     | Notes                                   |
|-----------------|--------------------------------|------------------------|-----------------------------------------|
| Domain controller | `DC01.lab.local`             | Windows Server 2025    | Sysmon, audit logging, Splunk forwarder |
| Client          | `WS01.lab.local`               | Windows 11 Pro         | Domain-joined, Splunk forwarder         |
| Domain          | `lab.local`                    | —                      | —                                       |

> Every scenario below is written against these two names. If your hosts are
> named differently, do a find-and-replace in the command you copy.

`users.csv` is the account list seeded into AD. Several accounts deliberately
share weak passwords (e.g. `Autumn2026!`, `Password1!!!`, `Welcome2026!`) — the
password-spray scenario relies on this.

---

## Installing / running PurpleSharp

1. Download the released `PurpleSharp.exe` from the
   [GitHub releases](https://github.com/mvelazc0/PurpleSharp/releases) onto the
   host you want to run it from.
2. Requires **.NET Framework 4.5** (present by default on Server 2025 / Win 11).
3. **Windows Defender / your EDR will likely flag or quarantine it** — it is a
   known offensive-simulation tool. On an isolated lab host, add a path
   exclusion for the folder you run it from, or temporarily disable real-time
   protection. (Doing this on a lab box is fine; never do it on a production
   machine.)
4. Run from an **elevated** PowerShell/cmd for any scenario marked *admin
   required* (local account creation, services, LSASS, log clearing).

### Two ways to invoke it

- **Ad-hoc technique:** `PurpleSharp.exe /t T1558.003 /var 1`
- **Playbook (what we use here):** `PurpleSharp.exe /pb playbook.json`

Each scenario ships a `*.json` playbook so runs are repeatable. Results are
written next to the playbook as `<name>_results.json`, and PurpleSharp prints a
timestamped log as it goes — note the timestamps, they bracket the window the
students should search.

### Flags you'll actually use

| Flag          | Meaning                                                        |
|---------------|----------------------------------------------------------------|
| `/pb <file>`  | run a JSON playbook                                            |
| `/t <ids>`    | run technique id(s), comma-separated                           |
| `/var <n>`    | technique variation (default 1)                                |
| `/rhost <h>`  | remote target host (triggers remote execution over WMI)        |
| `/ruser <u>`  | remote username                                                |
| `/d <domain>` | domain                                                         |
| `/rpwd <pwd>` | remote password (omit to be prompted, masked)                  |
| `/noopsec`    | disable PPID-spoofing opsec mode (louder, simpler telemetry)   |
| `/nocleanup`  | leave artifacts in place                                       |
| `/v`          | verbose                                                        |

> Flag names verified against PurpleSharp source (master). The official docs
> site was partly unreachable when this was written, so if a released build
> rejects a flag, run `PurpleSharp.exe` with no args to see its banner/usage.

---

## Splunk notes

Your logs arrive via the **Splunk Add-on for Microsoft Windows**. This lab mixes
two input styles, so the `source` prefix differs by channel:

- The **Windows Event Logs** (Security, System) are the classic `WinEventLog`
  input, under `sourcetype=WinEventLog` with the channel in `source`.
- **Sysmon** is forwarded as **XML** (`XmlWinEventLog`), with the channel in
  `source` and no separate `sourcetype` clause needed.

Base selectors the answer keys use:

```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
```

per channel:

| Channel        | selector                                                        | host field     |
|----------------|-----------------------------------------------------------------|----------------|
| Security log   | `source="WinEventLog:Security" sourcetype=WinEventLog`           | `ComputerName` |
| System log     | `source="WinEventLog:System" sourcetype=WinEventLog`             | `ComputerName` |
| Defender       | `source="WinEventLog:Microsoft-Windows-Windows Defender/Operational" sourcetype=WinEventLog` | `ComputerName` |
| Sysmon         | `source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"`   | **`Computer`** |

> `index=*` is used so the searches work regardless of which index the data
> lands in; narrow it to your real index name for speed once you know it.
>
> **The machine name has a different field per input.** Classic `WinEventLog`
> events (Security, System, Defender) call it `ComputerName`; XML Sysmon events
> call it `Computer` — Sysmon has **no** `ComputerName` field. A search that
> mixes both inputs uses Splunk's own **`host`** field, which every event has.
> This matters most with `stats … by`: a `by` field that's missing silently
> drops the event, so `stats count by ComputerName` on Sysmon returns *nothing*
> (while `table` would just show an empty column).
>
> Sysmon's event id *is* extracted as `EventCode` (verified), along with the
> usual Sysmon fields (`Image`, `ParentImage`, `CommandLine`, `TargetObject`,
> `SourceImage`, `RuleName`, …).
>
> **`table` vs `stats`.** `| table f1, f2` shows matching events with only those
> columns (like KQL `project`). `| stats count by f1, f2` groups them and adds a
> `count` column (like KQL `summarize count() by`). Both are typed commands; the
> Raw / List / Table dropdown on the Events tab is just a display mode.
>
> **Sysmon only runs where you install it.** In this lab that's DC01 and the
> clients you ran `Install-SysmonClient.ps1` on. A scenario whose evidence is
> Sysmon (01, and parts of 04/05) returns nothing from a host that has no Sysmon.

**Run each scenario once yourself and confirm the searches return the events
before relying on them.**

---

## Scenario index

| # | Folder | Theme | Run from | Admin? | Difficulty |
|---|--------|-------|----------|--------|------------|
| 1 | `scenario-01-recon`          | Hands-on-keyboard enumeration  | DC01 | no | ★★ |
| 2 | `scenario-02-password-spray` | Many failed logons, then a hit | win10-2 → DC01 | no | ★ |
| 3 | `scenario-03-kerberoasting`  | Service-ticket harvesting      | a client | no | ★★ |
| 4 | `scenario-04-persistence`    | Account + service + task       | a client | **yes** | ★★★ |
| 5 | `scenario-05-lateral-movement` | Pivot to the DC + cred access | console → DC01 | **yes** | ★★★★ |
| 6 | `scenario-06-conti`          | Full intrusion (capstone)      | win10-2 → DC01 | **yes** | ★★★★★ |

Suggested order is 1 → 6; each leans on skills from the one before, and 6 ties
them all together. Run them on
separate days (or space them out with idle time) so the student searches don't
overlap in time. Note the **date/time window** of each run — the student briefs
tell analysts "around when" an alert fired, and you fill in the real timestamp.

### Resetting between cohorts

Scenarios 1–3 leave no persistent artifacts (only logs). Scenarios 4–5 create a
local account / service / scheduled task — PurpleSharp cleans these up by
default, but verify with the cleanup checklist in each folder. Splunk data
ages out on its own; if you want a clean slate, run each scenario in a fresh
time window and tell students which window to search.
