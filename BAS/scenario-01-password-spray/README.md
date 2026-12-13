# Scenario 01 — Password spray · TEACHER / ANSWER KEY

**Student brief:** [`Assignments/01-noisy-logins-en.md`](../../Assignments/01-noisy-logins-en.md)
**ATT&CK:** T1110.003 — Brute Force: Password Spraying
**Run from:** an operator console → **targets `win10-2`** (remote) · **Admin:**
needs admin on the target · **Difficulty:** ★★

---

## The story we're telling

An attacker sprays a single common password — `Winter2026!` — against **every**
domain user, from the host **`win10-2`**, in **two forms back to back**:

1. a **Kerberos** spray (task 1, default protocol), then
2. an **NTLM** spray (task 2).

Three accounts use that password, so they fall in **both** waves. Compromised
(from `users.csv`):

| Account        | Dept       | Password     |
|----------------|------------|--------------|
| `hdeclercq`    | HR         | `Winter2026!` |
| `ylemmens`     | Operations | `Winter2026!` |
| `gverstraeten` | Operations | `Winter2026!` |

Everyone else fails. Two things make this a richer exercise than a plain spray:

- **It's run remotely.** PurpleSharp executes from an operator console and pushes
  the work onto `win10-2` over WMI, so on `win10-2` the process is **not**
  `PurpleSharp_x64.exe` — it's the disguised helpers `Installer.exe` and
  `xy.exe`. Students **cannot** just search for "purplesharp"; they have to
  reason from behaviour and spot an odd binary running from a temp folder.
- **Two auth protocols** leave two different event trails on the DC (Kerberos
  4771/4768 vs NTLM 4776), so students see the same attack from two angles.

---

## How to run it

This is a **remote** playbook (`"type": "remote"`, `remote_host: "win10-2"`).

1. Put `PurpleSharp_x64.exe` and `playbook.json` on the **operator console**
   (any box that can reach `win10-2` — this is *not* `win10-2` itself).
2. Make sure the creds in the playbook (`username: labadmin`, `domain:
   lab.local`) are a **local admin on `win10-2`**, and that WMI is reachable
   (TCP 135 + dynamic RPC + 445).
3. Run:
   ```powershell
   .\PurpleSharp_x64.exe /pb playbook.json /v
   ```
4. **Write down the start/end timestamps.** Results land in
   `playbook_results.json` on the console.

> **Keep the operator console out of Splunk.** The disguise only works if
> `win10-2`'s logs (showing `Installer.exe` / `xy.exe`) are what students see.
> If the console forwards its own logs, `PurpleSharp_x64.exe` shows up there and
> the cheat is back. Don't put a forwarder on the console (or send it to an index
> students can't read). `win10-2` **should** forward — that's the telemetry you
> want them to work from.

---

## Answer key — what the telemetry looks like

> **Where it runs.** On `win10-2`, PurpleSharp's helpers do the spraying:
> `C:\Windows\Temp\Installer.exe` (enumerator) and
> `…\AppData\Local\Temp\xy.exe` (simulator), launched by `WmiPrvSE.exe` because
> the operator console reached in over WMI. That WMI entry also leaves a
> **network logon (4624 Type 3)** on `win10-2` from the console's address.

The spray signature is **one source (`win10-2`)** validating **every account**
in short bursts, twice — once over Kerberos, once over NTLM — with three
successes each time.

**On the DC (`DC01`):**
- **Kerberos wave** — **4771** pre-authentication failed, `Failure_Code` = `0x18`
  (bad password), one per failed account; `Client_Address` = `win10-2`'s IP
  (IPv6-mapped). The three successes appear as **4768** (TGT issued) for
  `hdeclercq`, `ylemmens`, `gverstraeten`.
- **NTLM wave** — **4776** credential validation: failures carry `Error_Code` =
  `0xC000006A`, the three successes carry `Error_Code` = `0x0` (Audit Success);
  `Logon_Account` = target, `Source_Workstation` = `win10-2`.

**On `win10-2`:**
- **Sysmon Event 1** — `WmiPrvSE.exe` → `Installer.exe` → `xy.exe`. The odd
  binary in a temp path is the real IOC here (no "purplesharp" string to find).
- **Sysmon Event 11** — those binaries being written into `C:\Windows\Temp\`
  and `…\AppData\Local\Temp\`.
- **4624 Type 3** from the operator console (the WMI landing), and local
  **4625 / 4624 Type 2** for the spray attempts themselves.

### Splunk starter searches (confirm fields against one real event first)

**Kerberos fan-out on the DC** — one source, many target accounts:
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4771 Failure_Code=0x18
| stats count dc(Account_Name) as distinct_targets values(Account_Name) as targets
    by ComputerName, Client_Address
| where distinct_targets > 5
```

**NTLM fan-out on the DC** (same idea, 4776):
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4776 Error_Code=0xC000006A
| stats count dc(Logon_Account) as distinct_targets values(Logon_Account) as targets
    by ComputerName, Source_Workstation
| where distinct_targets > 5
```

**The successes** — the three accounts that were actually compromised:
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog
  ((EventCode=4768 Account_Name IN ("hdeclercq","ylemmens","gverstraeten"))
   OR (EventCode=4776 Error_Code=0x0 Logon_Account IN ("hdeclercq","ylemmens","gverstraeten")))
| table _time, ComputerName, EventCode, Account_Name, Logon_Account, Source_Workstation
```

**The disguised tool on `win10-2`** — the artifact students should find instead
of a PurpleSharp process:
```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" sourcetype=WinEventLog EventCode=1
  ParentImage="*\\WmiPrvSE.exe"
| table _time, ComputerName, ParentImage, Image, CommandLine, User
```

### What a good student answer identifies
- One source (`win10-2`) validating credentials for **many** accounts in short
  bursts — a spray, not a user mistyping.
- That it happened **twice with two protocols** (Kerberos then NTLM), same bad
  password across all accounts.
- The **three** compromised accounts (`hdeclercq`, `ylemmens`, `gverstraeten`).
- A **suspicious binary run from a temp folder via WMI** — reasoning from
  behaviour because there's no obvious tool name to grep for.
- The source host and timeframe; why per-account lockout didn't trigger.

> **Verify in your lab:** PurpleSharp's spray variations (task 1 = variation 1,
> task 2 = variation 2 with a `host_target`) can differ in whether attempts land
> as local (Type 2) or network (Type 3) logons, and on which host. Confirm the
> logon types and source host against your captured events before finalising the
> brief — the Kerberos-vs-NTLM split on the DC is the reliable part.

---

## Cleanup / reset

Remote runs delete the dropped helpers from the target by default. Confirm on
`win10-2`:

```powershell
Get-ChildItem C:\Windows\Temp\Installer.exe -ErrorAction SilentlyContinue        # should be gone
Get-ChildItem $env:LOCALAPPDATA\Temp\xy.exe -ErrorAction SilentlyContinue         # should be gone
```

No accounts were actually changed; reset the three passwords only if you want to
invalidate the hint.
