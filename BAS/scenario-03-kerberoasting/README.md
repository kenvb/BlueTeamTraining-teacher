# Scenario 03 — Kerberoasting · Answer key & setup

**Assignment:** [`Assignments/03-ticket-harvest-en.md`](../../Assignments/03-ticket-harvest-en.md)
**ATT&CK:** T1558.003 — Steal or Forge Kerberos Tickets: Kerberoasting
**Run from:** a domain client · **Admin:** not required · **Difficulty:** ★★

---

## The story we're telling

Any authenticated domain user can request a Kerberos **service ticket (TGS)**
for any account that has a Service Principal Name (SPN). The ticket is encrypted
with the service account's password hash — so an attacker requests tickets for
all SPN accounts and cracks them **offline**, invisibly to the domain. Here the
"attacker" (a normal logged-on domain user) requests TGS tickets for every
account with an SPN in one sweep.

Why this matters: **one user suddenly requesting a whole batch of service
tickets** is the Kerberoasting footprint, and it all happens over legitimate
Kerberos — no failed logons, no exploit. A legacy service account that still
only supports **RC4** makes it worse: its ticket comes back with the weak
`0x17` cipher, which cracks far faster offline.

---

## Prerequisite — an RC4 account for the downgrade tell

Kerberoasting only has something to show if accounts actually **have SPNs**. The
lab deployment already seeds some (e.g. `svc_sql` → `MSSQLSvc/sql01…`, `svc_web`
→ `HTTP/web01…`; `svc_backup` has no SPN, so it isn't roastable). Those are
AES-capable, so they roast as `0x12` (AES256) — which is why the `0x17` query
came back empty. That's fine for the **volume** signal, but to also get the
**RC4 downgrade** tell you need one RC4-only account. On the DC, add a legacy
account (keep it separate so your real ones stay AES):

```powershell
New-ADUser -Name "svc_legacy" -SamAccountName "svc_legacy" `
  -UserPrincipalName "svc_legacy@lab.local" `
  -AccountPassword (ConvertTo-SecureString "Summer2026!Svc" -AsPlainText -Force) `
  -Enabled $true -Description "Legacy app service account (lab)"
setspn -S MSSQLSvc/legacy01.lab.local:1433 lab\svc_legacy
Set-ADUser svc_legacy -Replace @{ "msDS-SupportedEncryptionTypes" = 4 }   # 4 = RC4-HMAC only
```

> `msDS-SupportedEncryptionTypes = 4` forces the KDC to issue that account's
> service tickets with RC4, because RC4 is the only key it has. Your existing
> accounts keep issuing `0x12` (AES256) — that contrast is the lesson. (If you'd
> rather not add an account, flip an existing one instead:
> `Set-ADUser svc_sql -Replace @{ "msDS-SupportedEncryptionTypes" = 4 }`.)

> **Volume at lab scale.** With only two or three SPN accounts, the "burst" is
> small — one user requesting 2–3 service tickets in seconds. That's still
> anomalous (a normal user requests a ticket only for a service they actually
> use), but if you want a punchier signal, add a few more SPN accounts to your
> deployment script so the fan-out is more obvious.

---

## How to run it

1. Copy `PurpleSharp_x64.exe` and `playbook.json` to the client.
2. Normal PowerShell (no elevation — any domain user can do this):
   ```powershell
   cd C:\Lab
   .\PurpleSharp_x64.exe /pb playbook.json
   ```
3. Note the timestamps. (The playbook's variation 1 roasts every SPN account;
   variation 2 = a random subset via `user_target_total`, variation 3 = specific
   `user_targets` as `"account#spn"` — switch if you want a narrower run.)

---

## Answer key — what the telemetry looks like

Kerberoasting is a **4769** story on the domain controller. There is **no**
failure or alert on the client — that's the point of the lesson.

**Security log (DC) — Event 4769 (Kerberos service ticket requested):**
- A burst of 4769 events for **many different `Service_Name`** values, all
  requested by the **same `Account_Name`**, from the **same `Client_Address`**,
  in a tight window. One user asking for a dozen service tickets at once is not
  normal — **that volume is the primary signal**, whatever the encryption.
- **Encryption downgrade.** Most tickets come back as `Ticket_Encryption_Type` =
  `0x12` (AES256, healthy). The roast of `svc_legacy` stands out as **`0x17`
  (RC4-HMAC)** — the weak cipher an attacker most wants, because it cracks
  fastest offline. In a fully-AES domain you may see *no* `0x17` at all, so don't
  rely on RC4 alone — lead with the volume.
- `Ticket_Options` typically `0x40810000`; `Account_Name` = the requesting user;
  `Service_Name` = each SPN account (incl. `svc_legacy`, `svc_sql`, …).

The only client-side artifact is the Sysmon **Event 1** for the simulator — and
as with the other scenarios, that's deliberately not the thing to investigate.

### Splunk starter searches (confirm fields against one real event first)

**Primary — one account pulling many service tickets** (works on any encryption):
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4769
| stats count dc(Service_Name) as distinct_spns values(Service_Name) as spns
    values(Ticket_Encryption_Type) as enc by Account_Name, Client_Address
| where distinct_spns > 1
| sort - distinct_spns
```
> Threshold `> 1` suits a small lab (one user asking for tickets to several
> services at once). Raise it in a busier environment. The point is the
> **fan-out from a single requester**, not the absolute count.

**The weak target — RC4 (`0x17`) tickets**, the easy-crack standout:
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4769 Ticket_Encryption_Type="0x17"
| table _time, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```
> If this is empty, your service accounts are all AES-capable (`0x12`). That's
> expected on a modern domain — create the RC4-only `svc_legacy` above to make
> the downgrade tell appear, or detect purely on volume with the first search.

### What you should have found

Now that the exercise is over, compare these against your own notes. You should have identified:

- **One account requesting many service tickets at once** — the core tell, far
  more than any real workflow needs.
- That the requests target **service accounts** (the SPN accounts), and that one
  of them (`svc_legacy`) came back with **weak RC4 (`0x17`)** encryption — a
  prime offline-cracking target — while the rest were AES (`0x12`).
- The requesting user, the source host (from `Client_Address`), and the window.
- Why it's so quiet: it's all legitimate Kerberos; the cracking happens offline,
  off the network, so there's nothing else to see.

---

## Cleanup / reset

Logs only. Your deployment's service accounts stay. This scenario only added
`svc_legacy` — leave it for re-runs, or remove it:
```powershell
Remove-ADUser svc_legacy -Confirm:$false
```
(If you flipped an existing account to RC4 instead, revert it, e.g.
`Set-ADUser svc_sql -Clear "msDS-SupportedEncryptionTypes"`.)
