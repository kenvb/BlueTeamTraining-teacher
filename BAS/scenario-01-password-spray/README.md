# Scenario 01 — Password spray · TEACHER / ANSWER KEY

**Student brief:** [`Assignments/01-noisy-logins-en.md`](../../Assignments/01-noisy-logins-en.md)
**ATT&CK:** T1110.003 — Brute Force: Password Spraying
**Run from:** WS01 (the client) · **Admin:** not required · **Difficulty:** ★

---

## The story we're telling

An attacker with a foothold on the client tries one common password
(`Autumn2026!`) against a list of domain users — the classic "one password, many
accounts" pattern that stays under per-account lockout thresholds. Three of the
targeted accounts actually use that password, so the spray **succeeds** for
them.

Successful hits (from `users.csv`):

| Account    | Dept  | Password    |
|------------|-------|-------------|
| `lpauwels` | HR    | `Autumn2026!` |
| `wvandamme`| Sales | `Autumn2026!` |
| `sdecock`  | Sales | `Autumn2026!` |

The other seven targets fail.

---

## How to run it

1. Copy `PurpleSharp.exe` and `playbook.json` to WS01 (e.g. `C:\Lab\`).
2. In a normal (non-elevated) PowerShell:
   ```powershell
   cd C:\Lab
   .\PurpleSharp.exe /pb playbook.json
   ```
3. **Write down the start/end timestamps** PurpleSharp prints — that's the
   window students will search. Results land in `playbook_results.json`.

> If Kerberos pre-auth behaves oddly in your lab, switch `"protocol"` to
> `"NTLM"` in the playbook to generate classic 4625/4776 failures instead of
> 4771. Re-run and confirm which events you actually get before assigning it.

---

## Answer key — what the telemetry looks like

> **The spray leaves a trail at two vantage points.** PurpleSharp's local spray
> (`T1110.003`) calls the logon API on the client, but each attempt still
> authenticates against the domain — so the failures show up **both on the DC**
> (as Kerberos/NTLM auth failures) **and on the client** (as local logon
> events). The **DC side is the cleaner detector** and is what a real spray
> looks like, so lead with it.

The signature is **one source** trying **many different accounts** in a tight
window — most failing (`Failure_Code 0x18` / `Error_Code 0xC000006A` = bad
password), a few succeeding.

**On the DC (`DC01`) — the primary trail:**
- **4771** — Kerberos pre-authentication failed. `Account_Name` is just the
  **target** account (single-valued here, unlike the client events),
  `Service_Name` = `krbtgt/lab.local`, `Client_Address` = the source client's IP
  (shown IPv6-mapped, e.g. `::ffff:192.168.5.239`), `Failure_Code` = `0x18`
  (bad password). One per failed account = the spray fan-out.
- **4776** — NTLM credential validation failed, for attempts that went over
  NTLM: `Logon_Account` = target, `Source_Workstation` = the client hostname
  (`DESKTOP-NH97RGF`), `Error_Code` = `0xC000006A` (bad password).
- **4768** — Kerberos TGT issued, for the three accounts that **succeed**
  (`lpauwels`, `wvandamme`, `sdecock`).

**On the client — the corroborating trail:**
- **4625** failed / **4624** successful logon, both **Logon Type 2
  (interactive)**, `Source_Network_Address` = `-`. On these, `Account_Name` is
  **multivalued**: the **Subject** that ran the spray (sample: `gverstraeten`)
  plus the **target**. `Process_Name` points at the PurpleSharp binary
  (`...\PurpleSharp_x64.exe`) — the common origin.
- Sysmon **Event 1**: process create for the PurpleSharp binary.

### Splunk starter searches (confirm fields against one real event first)

**Spray fan-out on the DC (start here)** — one source, many target accounts:
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4771 Failure_Code=0x18
| stats count dc(Account_Name) as distinct_targets values(Account_Name) as targets
    by ComputerName, Client_Address
| where distinct_targets > 5
```

**NTLM variant** (same idea, 4776):
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4776 Error_Code=0xC000006A
| stats count dc(Logon_Account) as distinct_targets values(Logon_Account) as targets
    by ComputerName, Source_Workstation
| where distinct_targets > 5
```

**The successes** — the three accounts that were actually compromised:
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4624
  Account_Name IN ("lpauwels","wvandamme","sdecock")
| table _time, ComputerName, Account_Name, Logon_Type, Process_Name
```
> On the client this is Type 2 with `Account_Name` multivalued (Subject +
> target). You can also confirm the successes on the DC via **4768** (TGT issued)
> for those three accounts.

### What a good student answer identifies
- One source authenticating as **many** accounts in a tight window (spray, not a
  single user mistyping), with the bad-password failure codes.
- The **three** accounts that were actually compromised.
- The source host/IP and the timeframe.
- Why per-account lockout didn't trigger (one guess per account).

---

## Optional — a remote variant

The local spray already gives you the canonical DC-side detection (the 4771 /
4776 fan-out above), so you don't need this for realism. But if you also want a
**network logon** to land on a target host as Type 3 (4624/4625 Type 3 with a
real source address, the shape of a spray aimed straight at a host rather than
driven through the client's LSA), run the spray remotely so the attempt crosses
the wire:

```powershell
.\PurpleSharp_x64.exe /rhost DC01.lab.local /d lab.local /ruser <admin> /t T1110.003
```

If the 4771 events don't appear in your lab, enable **Audit Kerberos
Authentication Service** (and **Audit Credential Validation** for 4776) in the
DC's audit policy. Confirm what you actually get before building a brief around
a specific event.

---

## Cleanup / reset
No persistent artifacts — logs only. The three "compromised" accounts were not
actually changed; reset their passwords only if you want to invalidate the hint.
