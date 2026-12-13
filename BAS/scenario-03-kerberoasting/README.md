# Scenario 03 — Kerberoasting · Answer key & setup

**Assignment:** [`Assignments/03-ticket-harvest-en.md`](../../Assignments/03-ticket-harvest-en.md)
**ATT&CK:** T1558.003 — Steal or Forge Kerberos Tickets: Kerberoasting
**Run from:** WS01 · **Admin:** not required · **Difficulty:** ★★

---

## The story we're telling

Any authenticated domain user can request a Kerberos **service ticket (TGS)**
for any account that has a Service Principal Name (SPN). The ticket is encrypted
with the service account's password hash — so an attacker requests tickets for
all SPN accounts and cracks them **offline**, invisibly to the domain. Here the
"attacker" (a normal logged-on user on WS01) requests TGS tickets for every
account with an SPN in one sweep.

Why this matters: a single user suddenly requesting many service tickets,
especially with the weak **RC4** cipher, is the Kerberoasting footprint — and it
all happens over legitimate Kerberos, no failed logons, no exploit.

---

## Prerequisite — make sure there's something to roast

Variation 1 requests tickets for **every account that has an SPN**. A fresh
domain may only have `krbtgt` and machine accounts. For a realistic exercise,
seed at least one **service account with an SPN** before running. On the DC:

```powershell
# Example service account (adjust password/name to taste)
New-ADUser -Name "svc_sql" -SamAccountName "svc_sql" `
  -UserPrincipalName "svc_sql@lab.local" `
  -AccountPassword (ConvertTo-SecureString "Summer2026!Svc" -AsPlainText -Force) `
  -Enabled $true -Description "SQL service account (lab)"

setspn -S MSSQLSvc/DC01.lab.local:1433 lab\svc_sql
```

Now `svc_sql` is roastable and shows up as the interesting target in the logs.

---

## How to run it

1. Copy `PurpleSharp.exe` and `playbook.json` to WS01.
2. Normal PowerShell (no elevation — any domain user can do this):
   ```powershell
   cd C:\Lab
   .\PurpleSharp.exe /pb playbook.json
   ```
3. Note the timestamps. (Variation 2 = random subset with `user_target_total`,
   variation 3 = specific `user_targets` as `"account#spn"` — switch if you want
   a narrower run.)

---

## Answer key — what the telemetry looks like

Kerberoasting is a **4769** story on the domain controller.

**Security log (DC) — Event 4769 (Kerberos service ticket requested):**
- A burst of 4769 events for **many different `ServiceName` / `ServiceSid`**
  values, all requested by the **same user** (whoever ran it on WS01), from the
  **same client address** (WS01), in a tight window.
- **Ticket Encryption Type `0x17` (RC4-HMAC)** on the requests — the hallmark of
  a Kerberoasting attempt, since attackers prefer RC4 for faster offline
  cracking. (`0x12` = AES256 is the "healthy" default; a flip to `0x17` is the
  red flag.)
- **Ticket Options** typically `0x40810000`.
- The targeted SPN accounts — including `svc_sql` if you seeded it.

There is generally **no** corresponding failure/alert on the client — that's the
point of the lesson. The only client-side artifact is the Sysmon **Event 1** for
`PurpleSharp.exe`.

### Splunk starter searches (adjust to your env)

Many service tickets from one user in a short window:
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4769
| stats count dc(ServiceName) as distinct_spns values(ServiceName) as spns
    by Account_Name, Client_Address
| where distinct_spns > 3
```

RC4 tickets specifically (the strong signal):
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4769 Ticket_Encryption_Type="0x17"
| table _time, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```

> Field names for the encryption type vary by sourcetype
> (`Ticket_Encryption_Type`, `Ticket Encryption Type`, or inside the message).
> Confirm against one event, then adjust.

### What you should have found

Now that the exercise is over, compare these against your own notes. You should have identified:

- One account requesting service tickets for **many services** at once (not the
  one-or-two a real workflow needs).
- The use of **RC4 / 0x17** encryption as the suspicious indicator.
- The requesting user and source host (WS01), and the timeframe.
- Why this is quiet: it's all legitimate Kerberos, cracking happens offline.

---

## Cleanup / reset
Logs only. Leave `svc_sql` in place for re-runs, or remove it:
`Remove-ADUser svc_sql` on the DC.
