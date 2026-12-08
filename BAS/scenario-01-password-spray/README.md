# Scenario 01 — Password spray · TEACHER / ANSWER KEY

**Student brief:** [`Assignments/01-noisy-logins-en.md`](../../Assignments/01-noisy-logins-en.md)
**ATT&CK:** T1110.003 — Brute Force: Password Spraying
**Run from:** WS01 (the client) · **Admin:** not required · **Difficulty:** ★

---

## The story we're telling

An attacker with a foothold on the client runs a **low-and-slow password spray**:
four separate waves, ~60 seconds apart, each trying **one** common seasonal
password against **every** domain user (one guess per account per wave, so
per-account lockout never trips). The passwords tried, in order:

1. `WinterNacht2026!` — no hits
2. `December2026!` — no hits
3. `Welcome01!` — no hits
4. `Autumn2026!` — **lands** on three accounts

Only the fourth wave compromises anyone. Successful hits (from `users.csv`):

| Account    | Dept  | Password    |
|------------|-------|-------------|
| `lpauwels` | HR    | `Autumn2026!` |
| `wvandamme`| Sales | `Autumn2026!` |
| `sdecock`  | Sales | `Autumn2026!` |

Everyone else fails every wave. The teaching point is the **shape**: one source,
many accounts, repeated in bursts with a changing password — nothing like a user
fumbling their own login.

---

## How to run it

1. Copy `PurpleSharp_x64.exe` and `playbook.json` to the client (e.g. `C:\Lab\`).
2. In a normal (non-elevated) PowerShell:
   ```powershell
   cd C:\Lab
   .\PurpleSharp_x64.exe /pb playbook.json
   ```
3. **Write down the start/end timestamps** PurpleSharp prints — that's the
   window students will search. Results land in `playbook_results.json`.

> The playbook uses `"protocol": "NTLM"`, so the DC-side signal is **4776**
> (credential validation), not Kerberos 4771. It also targets *all* domain users
> (`user_target_type: 2`, up to 1000), so each wave is roughly one attempt per
> enabled account. Confirm the event count matches your directory size.

---

## Answer key — what the telemetry looks like

> **The spray leaves a trail at two vantage points.** PurpleSharp's local spray
> (`T1110.003`) calls the logon API on the client, but each attempt still
> validates against the domain — so the failures show up **both on the DC** (NTLM
> credential validation) **and on the client** (as local logon events). The **DC
> side is the cleaner detector**, so lead with it.

The signature is **one source** trying **every account** in a short burst, four
times over ~4 minutes, each wave with a different password — almost all failing
(`Error_Code 0xC000006A` = bad password), three succeeding in the final wave.

**On the DC (`DC01`) — the primary trail:**
- **4776** — "The computer attempted to validate the credentials for an
  account." For failures: `Error_Code` = `0xC000006A` (bad password). For the
  three successes: **4776 with `Error_Code 0x0`** (Audit Success). Either way
  `Logon_Account` = the target and `Source_Workstation` = the client hostname
  (`DESKTOP-NH97RGF`) — the constant source across every account is the tell.
- Because the spray is **NTLM**, you will **not** see Kerberos 4771/4768 here.
- Four bursts of 4776 Failure events, ~60s apart = the four waves.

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
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4776 Error_Code=0xC000006A
| stats count dc(Logon_Account) as distinct_targets values(Logon_Account) as targets
    by ComputerName, Source_Workstation
| where distinct_targets > 5
```

**See the waves** — the burst-pause-burst rhythm gives the spray away:
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4776 Error_Code=0xC000006A
| timechart span=30s count by Source_Workstation
```

**The successes** — the three accounts that were actually compromised:
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4776 Error_Code=0x0
  Logon_Account IN ("lpauwels","wvandamme","sdecock")
| table _time, ComputerName, Logon_Account, Source_Workstation
```
> Cross-check on the client with **4624 Type 2** for those three accounts
> (`Account_Name` is multivalued there: Subject + target).

### What a good student answer identifies
- One source validating credentials for **many** accounts in short bursts
  (spray, not a single user mistyping), with the `0xC000006A` bad-password code.
- That it ran as **multiple waves** with a **different password each time** — the
  attacker cycling common guesses.
- The **three** accounts compromised, and that it was the **last wave**
  (`Autumn2026!`) that worked.
- The source host and the timeframe; why per-account lockout didn't trigger.

---

## Optional — a remote variant (not currently used)

Running the spray from a separate box with `/rhost` would hide the
`PurpleSharp_x64.exe` process from the victim's logs (students couldn't just
search for it). It needs WMI reachable (TCP 135 + dynamic RPC + 445) and
local-admin creds on the target, and it proved fiddly to get working in this
lab, so the scenario stays **local** for now:

```powershell
.\PurpleSharp_x64.exe /rhost <target>.lab.local /d lab.local /ruser <admin> /t T1110.003
```

If you revisit it, note that the obvious `Process_Name = PurpleSharp` tell is
the main reason to bother — see the discussion for the trade-offs.

> If 4776 doesn't appear in your lab, enable **Audit Credential Validation** in
> the DC's audit policy. Confirm what you actually get before building a brief
> around a specific event.

---

## Cleanup / reset
No persistent artifacts — logs only. The three "compromised" accounts were not
actually changed; reset their passwords only if you want to invalidate the hint.
