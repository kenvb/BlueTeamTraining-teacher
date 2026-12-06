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

Expect a burst of logon activity from a **single source host** against **many
distinct target accounts** in a short window, with a **few successes** mixed
into many failures.

**Security log (DC):**
- **4771** Kerberos pre-authentication failed (failure code `0x18` = bad
  password) — one per failed account, if protocol = Kerberos.
  *If protocol = NTLM:* **4625** failed logon and/or **4776** credential
  validation failures on the DC instead.
- **4768** Kerberos TGT requested / **4624** successful logon — for the three
  accounts that succeed (`lpauwels`, `wvandamme`, `sdecock`).
- Same **source workstation / IP** (WS01) across all of them.
- Many **different** `TargetUserName` values, one attempt each, clustered in
  time = the spray signature.

**Sysmon (WS01):**
- **Event 1** process create for `PurpleSharp.exe` (and the account it ran
  under) — the origin of the activity.

### Splunk starter searches (adjust index/sourcetype/fields to your env)

Failed-auth burst by source and the spread of targets:
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog (EventCode=4771 OR EventCode=4625 OR EventCode=4776)
| stats count dc(TargetUserName) as distinct_targets values(TargetUserName) as targets by Computer, IpAddress
| where distinct_targets > 5
```

Successful logons for the sprayed accounts right after the failures:
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4624
  TargetUserName IN ("lpauwels","wvandamme","sdecock")
| table _time, TargetUserName, LogonType, IpAddress, WorkstationName
```

### What a good student answer identifies
- One source hammering many accounts in a tight window (spray, not a single
  user mistyping).
- The **three** accounts that were actually compromised.
- The source host (WS01) and the timeframe.
- Why per-account lockout didn't trigger (one guess per account).

---

## Cleanup / reset
No persistent artifacts — logs only. The three "compromised" accounts were not
actually changed; reset their passwords only if you want to invalidate the hint.
