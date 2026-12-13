# Scenario 05 — Lateral movement to the DC + credential access · Answer key & setup

**Assignment:** [`Assignments/05-reaching-the-crown-jewels-en.md`](../../Assignments/05-reaching-the-crown-jewels-en.md)
**ATT&CK:** T1047 (WMI remote exec / lateral movement), T1003.001 (LSASS memory
dump), plus a little discovery on the DC
**Run from:** WS01, **targeting** DC01 · **Admin:** **required** (privileged
domain credential) · **Difficulty:** ★★★★

---

## The story we're telling

The capstone. The attacker has gone from a foothold on the client to holding a
**privileged domain credential** (imagine scenarios 1–4 fed into this). From
WS01 they reach across the network to the **domain controller**, execute code on
it remotely over WMI, and attempt to **dump LSASS** — the memory of the process
that holds credentials. If that succeeds on a DC, it's game over for the domain.

This is the scenario that spans **two hosts**: the activity *originates* on WS01
but the juicy telemetry lands on **DC01**. Students have to pivot their
investigation from the client to the server — the main skill being taught here.

---

## Prerequisite — a privileged remote credential

Remote execution onto the DC needs an account with **local admin on DC01**
(i.e. a Domain Admin, or your lab `Administrator`). `users.csv` has no Domain
Admin by design. Either use your lab `Administrator`, or designate one lab
account as the "compromised admin" for the story — e.g. promote `avermeulen`
(the System Administrator persona) for the exercise:

```powershell
# On the DC, only if you want avermeulen to be the compromised-admin in the story
Add-ADGroupMember -Identity "Domain Admins" -Members avermeulen
```

> Remove it again afterwards (`Remove-ADGroupMember`) if you don't want a
> standing Domain Admin in the lab.

---

## How to run it

PurpleSharp drives this with the remote flags (no local playbook needed — the
`/rhost` path uploads a helper to the target over WMI and runs the techniques
there).

1. Copy `PurpleSharp.exe` to WS01.
2. **Elevated** PowerShell on WS01:
   ```powershell
   cd C:\Lab
   .\PurpleSharp.exe /rhost DC01.lab.local /d lab.local /ruser avermeulen /t T1003.001 /v
   ```
   - Omit `/rpwd` and you'll be prompted for the password (masked). Or add
     `/rpwd "<password>"`.
   - Swap `/ruser avermeulen` for `Administrator` if you went that route.
3. To add the discovery flavour on the DC, run a second pass:
   ```powershell
   .\PurpleSharp.exe /rhost DC01.lab.local /d lab.local /ruser avermeulen /t T1082,T1033 /v
   ```
4. Note timestamps. Verbose (`/v`) prints the remote helper log so you can see
   what ran on the DC.

> **LSASS access may be blocked** by Credential Guard / Defender ASR / Attack
> Surface Reduction rules on Server 2025. If T1003.001 is blocked you'll still
> get the *lateral-movement* telemetry (WMI + remote logon) **plus** the
> block/alert itself — which is a perfectly good thing for students to find.
> Decide whether you want the "attempt blocked" or "attempt succeeded" version
> and set the DC's protections accordingly before the exercise.

---

## Answer key — what the telemetry looks like

Two threads: a **remote-execution / logon** thread, and a **credential-access**
thread, spanning WS01 → DC01.

**On WS01 (origin):**
- Sysmon **Event 1**: `PurpleSharp.exe` elevated.
- Sysmon **Event 3**: outbound connection to DC01 on **135** (RPC/DCOM) and the
  dynamic RPC range / **445** — the WMI channel.

**On DC01 (target) — Security log:**
- **4624** logon, **Logon Type 3** (network), with the attacker's account
  (`avermeulen`), **SourceNetworkAddress = WS01's IP** — the lateral-movement
  landing. Possibly **4672** (special privileges assigned) for the admin logon.
- **4688** (process creation) if you audit it: `WmiPrvSE.exe` spawning the
  uploaded helper / `cmd` / `powershell`.

**On DC01 (target) — Sysmon:**
- **Event 1**: `WmiPrvSE.exe` as parent spawning the helper executable from a
  temp path (default drop is `C:\Windows\Temp\Scout.exe`), then
  `powershell.exe`/`cmd.exe`.
- **Event 11** (file create): the helper/simulator binary written to
  `C:\Windows\Temp\` (and under a user profile `Downloads` folder).
- **Event 10** (process access): a handle opened to **`lsass.exe`** with access
  rights like `0x1010`/`0x1410` — the **LSASS dump** signature. This is the
  single strongest indicator.
- **Event 8** (CreateRemoteThread) may also appear depending on the dump method.

**On DC01 — if blocked:** Defender/ASR event in
`Microsoft-Windows-Windows Defender/Operational` or an ASR block event, instead
of a successful handle to lsass.

### Splunk starter searches (adjust to your env)

Network logon to the DC from the client:
```spl
index=* source="WinEventLog:Security" sourcetype=WinEventLog EventCode=4624 Logon_Type=3
  ComputerName="DC01*" Account_Name="avermeulen"
| table _time, ComputerName, Account_Name, Logon_Type, Source_Network_Address, Workstation_Name
```

WMI provider spawning a process on the DC:
```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
  ComputerName="DC01*" ParentImage="*\\WmiPrvSE.exe"
| table _time, ComputerName, ParentImage, Image, CommandLine, User
```

LSASS access — the credential-dump smoking gun:
```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10
  ComputerName="DC01*" TargetImage="*\\lsass.exe"
| table _time, ComputerName, SourceImage, GrantedAccess, CallTrace
```

Suspicious binary dropped in Temp on the DC:
```spl
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11
  ComputerName="DC01*" TargetFilename="*\\Windows\\Temp\\*.exe"
| table _time, ComputerName, Image, TargetFilename
```

### What you should have found

Now that the exercise is over, compare these against your own notes. You should have identified:

- Activity that **starts on WS01 and lands on DC01** — the pivot.
- A **network logon (type 3)** to the DC using an admin account from the client.
- Remote code execution via **WMI** (`WmiPrvSE.exe` parent) and a dropped binary
  in `C:\Windows\Temp`.
- An attempt to **access LSASS** on the DC (or the block event, if prevented).
- Why a DC is the worst possible place for this: it holds every credential.

---

## Cleanup / reset — VERIFY AFTER EACH RUN

Remote runs delete the uploaded helper/simulator and their logs from DC01 by
default. Confirm on DC01 (elevated):

```powershell
Get-ChildItem C:\Windows\Temp\Scout.exe -ErrorAction SilentlyContinue   # should be gone
Get-ChildItem C:\Users\*\Downloads\Firefox_Installer.exe -ErrorAction SilentlyContinue
```

If you added `avermeulen` to Domain Admins for the story, remove it:
```powershell
Remove-ADGroupMember -Identity "Domain Admins" -Members avermeulen -Confirm:$false
```
No real credentials leave the lab — T1003.001 generates the LSASS-access
telemetry; it does not exfiltrate anything.
