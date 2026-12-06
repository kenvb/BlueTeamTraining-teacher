# BlueTeamTraining — teacher repo

Breach-and-attack-simulation scenarios for training entry-level SOC analysts in
a small Active Directory lab (`lab.local`): a Windows Server 2025 domain
controller and a Windows 11 Pro client, both forwarding Windows event + Sysmon
logs to Splunk.

Attacker behaviour is simulated with [PurpleSharp](https://www.purplesharp.com/),
which generates authentic telemetry **without** performing real attacks — it
produces the event logs an attack would, so analysts can practise investigating
them in Splunk.

## Layout

- **`BAS/`** — the teacher side. How to run each simulation, the PurpleSharp
  playbooks, and the **answer keys**. Also `users.csv`, the seeded AD accounts.
  Keep this private from students until you choose to share it.
- **`Assignments/`** — the student side. One self-contained markdown brief per
  scenario. Each describes a situation to investigate and does **not** reveal
  which events or searches to look for. The **Dutch (Flemish)** version is the
  standard (`NN-slug.md`); an English version sits beside it (`NN-slug-en.md`).

| # | Opdracht (NL) | Brief (EN) | Teacher material |
|---|---------------|------------|------------------|
| 1 | [Druk verkeer bij het aanmelden](Assignments/01-noisy-logins.md) | [en](Assignments/01-noisy-logins-en.md) | [password spray](BAS/scenario-01-password-spray/) |
| 2 | [Iemand kijkt rond](Assignments/02-someone-looking-around.md) | [en](Assignments/02-someone-looking-around-en.md) | [recon](BAS/scenario-02-recon/) |
| 3 | [Ticketoogst](Assignments/03-ticket-harvest.md) | [en](Assignments/03-ticket-harvest-en.md) | [kerberoasting](BAS/scenario-03-kerberoasting/) |
| 4 | [Blijven plakken](Assignments/04-staying-power.md) | [en](Assignments/04-staying-power-en.md) | [persistence](BAS/scenario-04-persistence/) |
| 5 | [Naar het kroonjuweel](Assignments/05-reaching-the-crown-jewels.md) | [en](Assignments/05-reaching-the-crown-jewels-en.md) | [lateral movement](BAS/scenario-05-lateral-movement/) |

Start with [`BAS/README.md`](BAS/README.md) for lab setup, PurpleSharp install
notes, and Splunk guidance.
