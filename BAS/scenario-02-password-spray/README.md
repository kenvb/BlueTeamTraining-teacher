# Scenario 02 — Password spray · Answer key & setup

**Assignment:** [`Assignments/02-noisy-logins-en.md`](../../Assignments/02-noisy-logins-en.md)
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

- **It's run remotely.** The simulator runs from a separate console and pushes
  the work onto `win10-2`, so the tool that produced all this doesn't appear in
  the logs you investigate. That's deliberate: there's no "find the attacker's
  program" shortcut, so the detection has to come from the attack's behaviour —
  exactly as it would in the real world, where you rarely get the attacker's
  binary handed to you.
- **Two auth protocols** leave two different event trails on the DC (Kerberos
  4771/4768 vs NTLM 4776), so you see the same attack from two angles.

---

## How to run it

This is a **remote** playbook (`"type": "remote"`, `remote_host: "win10-2"`).

> **Design intent.** The spray runs remotely from `win10-2` using innocuously
> named helpers *on purpose* — not so students hunt the simulator, but so they
> **can't shortcut the exercise by finding it**. There is intentionally no "find
> the evil binary" step here. Detection is meant to rest on the **spray
> behaviour in the authentication logs** (below), which is what a real spray
> looks like whatever tool produced it.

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

> **Keep the operator console out of Splunk.** If the console forwards its own
> logs, `PurpleSharp_x64.exe` shows up there and students can shortcut the whole
> exercise by searching for it. Don't put a forwarder on the console (or send it
> to an index students can't read).

---

## Answer key — what the telemetry looks like

The whole scenario is an **authentication-log story on the DC**: **one source
(`win10-2`)** validating **every account** in short bursts, twice — once over
Kerberos, once over NTLM — with three successes each time. The simulator itself
is not part of the investigation; the whole signal is in the auth telemetry.

**On the DC (`DC01`):**
- **Kerberos wave** — **4771** pre-authentication failed, `Failure_Code` = `0x18`
  (bad password), one per failed account; `Client_Address` = `win10-2`'s IP
  (IPv6-mapped). The three successes appear as **4768** (TGT issued) for
  `hdeclercq`, `ylemmens`, `gverstraeten`.
- **NTLM wave** — **4776** credential validation: failures carry `Error_Code` =
  `0xC000006A`, the three successes carry `Error_Code` = `0x0` (Audit Success);
  `Logon_Account` = target, `Source_Workstation` = `win10-2`.

The constant source (`win10-2`) across every targeted account, in two protocol
bursts, is the spray. That's the whole signal — no host-side process hunting
required or intended.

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

**Client-side corroboration — the spray's outbound burst** (needs Sysmon on
`win10-2`). The spray runs *on* `win10-2`, so its Sysmon **Event 3** shows one
process firing a burst of connections at the DC's authentication ports (88
Kerberos, 445/139 SMB-NTLM, 389 LDAP) — the same attack seen from the source
side. The standout row is a single `Image` on `win10-2` talking to the DC's IP:

```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| stats dc(DestinationPort) as ports values(DestinationPort) as port_list by Computer, Image, DestinationIp
| sort - ports
```

Because a spray is *volume*, a count-first variant makes it even more obvious —
one process, one destination (the DC), a huge connection count:

```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| stats count as connections dc(DestinationPort) as ports values(DestinationPort) as port_list by Computer, Image, DestinationIp
| sort - connections
```

> This view *does* name the connecting helper, so treat it as after-the-fact
> confirmation — the **intended** signal is still the DC auth-log behaviour
> above (one source, many accounts, two protocols), which holds whatever the
> tool is called. It also needs Sysmon forwarding from `win10-2`; if the client
> has no Sysmon, you simply lean on the DC auth logs.

### What you should have found

Now that the exercise is over, compare these against your own notes. You should have identified:

- One source (`win10-2`) validating credentials for **many** accounts in short
  bursts — a spray, not a user mistyping.
- That it happened **twice with two protocols** (Kerberos then NTLM), same bad
  password across all accounts.
- The **three** compromised accounts (`hdeclercq`, `ylemmens`, `gverstraeten`).
- The source host and timeframe; why per-account lockout didn't trigger.

> **Verify in your lab:** confirm the DC-side field names (`Failure_Code`,
> `Error_Code`, `Client_Address`, `Source_Workstation`) and that the source
> shows as `win10-2` on both waves. The Kerberos-vs-NTLM split is the reliable
> part; the exact success events (4768 vs 4776 `0x0`) are worth eyeballing once.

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
