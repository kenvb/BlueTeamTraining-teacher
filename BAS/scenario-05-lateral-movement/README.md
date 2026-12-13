# Scenario 05 — Lateral movement to the DC + credential access · Answer key & setup

**Assignment:** [`Assignments/05-reaching-the-crown-jewels-en.md`](../../Assignments/05-reaching-the-crown-jewels-en.md)
**ATT&CK:** T1047 (WMI remote execution / lateral movement) and T1003.001
(OS Credential Dumping: LSASS Memory)
**Run from:** an operator console, **targeting the DC** · **Admin:** **required**
(privileged domain credential) · **Difficulty:** ★★★★

---

## The story we're telling

The capstone. The attacker has gone from a foothold on the client to holding a
**privileged domain credential** (imagine scenarios 1–4 fed into this). From
their foothold they reach across the network to the **domain controller**,
execute code on it remotely over WMI, and attempt to **dump LSASS** — the memory
of the process that holds credentials. If that succeeds on a DC, it's game over
for the domain.

This is the scenario that spans **two hosts**: the activity *originates* from the
attacker's foothold but the juicy telemetry lands on the **DC**. The main skill
is pivoting the investigation from the source host to the server by following the
network logon.

---

## Prerequisite — a privileged remote credential

Remote execution onto the DC, and dumping LSASS there, needs an account with
**admin rights on the DC** (a Domain Admin, or your lab `Administrator`). The
playbook uses `labadmin` — make sure that account qualifies, or change
`username` in `playbook.json` to one that does. `users.csv` has no Domain Admin
by design; if you want a lab persona as the "compromised admin" for the story,
promote one for the exercise and point the playbook at it:

```powershell
# Optional: use a lab user as the compromised admin instead of labadmin
Add-ADGroupMember -Identity "Domain Admins" -Members avermeulen
```

> Remove it again afterwards (`Remove-ADGroupMember`) if you don't want a
> standing Domain Admin in the lab.

---

## How to run it

This is a **remote** playbook (`"type": "remote"`, `remote_host: "dc01"`).
PurpleSharp runs on the operator console, reaches the DC over WMI, drops the
helper (`C:\Windows\Temp\Installer.exe`) and runs the techniques there: a WMI
remote-exec (`T1047`) and the LSASS dump (`T1003.001`).

1. Put `PurpleSharp_x64.exe` and `playbook.json` on the **operator console**
   (not the DC). Adjust `remote_host` / `domain` / `username` in the playbook to
   your lab, and make sure `username` has admin on the DC.
2. **Elevated** PowerShell:
   ```powershell
   cd C:\Lab
   .\PurpleSharp_x64.exe /pb playbook.json /v
   ```
   It prompts for the password (masked). `/v` prints the remote helper log so
   you can see what ran on the DC. Note the start/end timestamps.

> As with the other scenarios, keep the operator console out of Splunk so its
> `PurpleSharp_x64.exe` process isn't a shortcut — the investigation is the
> DC-side behaviour below.

> **LSASS access may be blocked** by Credential Guard / Defender ASR / Attack
> Surface Reduction rules on Server 2025. If T1003.001 is blocked you'll still
> get the *lateral-movement* telemetry (WMI + remote logon) **plus** the
> block/alert itself — which is a perfectly good thing for students to find.
> Decide whether you want the "attempt blocked" or "attempt succeeded" version
> and set the DC's protections accordingly before the exercise.

---

## Answer key — what the telemetry looks like

Two threads: a **remote-execution / logon** thread, and a **credential-access**
thread. The origin is the operator console (deliberately not forwarded), so the
whole visible trail is **on the DC** — the DC itself reveals where the attack
came from via the source address on the network logon.

**On the DC — Security log:**
- **4624** logon, **Logon Type 3** (network), with the attacker's account
  (`labadmin`), **`Source_Network_Address` = the origin host's IP** — the
  lateral-movement landing, and the breadcrumb back to the source. Possibly
  **4672** (special privileges assigned) for the admin logon.
- **4688** (process creation) if you audit it: `WmiPrvSE.exe` spawning the
  uploaded helper / `cmd` / `powershell`.

**On the DC — Sysmon:**
- **Event 1**: `WmiPrvSE.exe` as parent spawning the helper from a temp path
  (`C:\Windows\Temp\Installer.exe`), then `powershell.exe` / `cmd.exe`.
- **Event 11** (file create): the helper written to `C:\Windows\Temp\`, and the
  simulator under `…\AppData\Local\Temp\xy.exe`.
- **Event 10** (process access): a handle opened to **`lsass.exe`** with access
  rights like `0x1010` / `0x1410` — the **LSASS dump** signature. This is the
  single strongest indicator, and it's about the *behaviour* (something opened
  lsass), not the binary's name.
- **Event 8** (CreateRemoteThread) may also appear depending on the dump method.

**On the DC — if blocked:** Defender/ASR event in
`Microsoft-Windows-Windows Defender/Operational` or an ASR block event, instead
of a successful handle to lsass.

### Splunk starter searches (adjust to your env)

Network logon to the DC from the attacker's host (the pivot):
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4624 Logon_Type=3
  ComputerName="dc01*" Account_Name="labadmin"
| table _time, ComputerName, Account_Name, Logon_Type, Source_Network_Address, Workstation_Name
```
> Match `Account_Name` / `ComputerName` to the account and DC you actually used.

WMI provider spawning a process on the DC:
```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
  ComputerName="dc01*" ParentImage="*\\WmiPrvSE.exe"
| table _time, ComputerName, ParentImage, Image, CommandLine, User
```

LSASS access — the credential-dump smoking gun:
```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10
  ComputerName="dc01*" TargetImage="*\\lsass.exe"
| table _time, ComputerName, SourceImage, GrantedAccess, CallTrace
```

Suspicious binary dropped in Temp on the DC:
```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11
  ComputerName="dc01*" TargetFilename="*\\Windows\\Temp\\*.exe"
| table _time, ComputerName, Image, TargetFilename
```

### What you should have found

Now that the exercise is over, compare these against your own notes. You should have identified:

- Activity that **lands on the DC from another host** — the pivot, traced via
  the source address on the network logon.
- A **network logon (type 3)** to the DC using an admin account.
- Remote code execution via **WMI** (`WmiPrvSE.exe` parent) and a dropped binary
  in `C:\Windows\Temp`.
- An attempt to **access LSASS** on the DC (or the block event, if prevented).
- Why a DC is the worst possible place for this: it holds every credential.

---

## Cleanup / reset — VERIFY AFTER EACH RUN

Remote runs delete the uploaded helper/simulator and their logs from the DC by
default. Confirm on the DC (elevated):

```powershell
Get-ChildItem C:\Windows\Temp\Installer.exe -ErrorAction SilentlyContinue   # should be gone
Get-ChildItem C:\Users\*\AppData\Local\Temp\xy.exe -ErrorAction SilentlyContinue
```

If you promoted a lab user to Domain Admins for the story, remove it:
```powershell
Remove-ADGroupMember -Identity "Domain Admins" -Members avermeulen -Confirm:$false
```
No real credentials leave the lab — T1003.001 generates the LSASS-access
telemetry; it does not exfiltrate anything.
