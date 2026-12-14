# BlueTeamTraining — teacher repo

Breach-and-attack-simulation scenarios for training entry-level SOC analysts in
a small Active Directory lab (`lab.local`): a Windows Server 2025 domain
controller and one or more Windows 11 Pro clients, all forwarding Windows event
+ Sysmon logs to Splunk.

> **Hostnames are examples.** Names like `DC01`, `win10-2` or `DESKTOP-NH97RGF`
> throughout this repo are just placeholders — `win10-2` is simply *a* client,
> and there may be several. Your actual exercise will use whatever hostnames your
> lab was built with. Treat the names as "the DC" / "a client" and match them to
> your own environment.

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
| 1 | [Iemand kijkt rond](Assignments/01-someone-looking-around.md) | [en](Assignments/01-someone-looking-around-en.md) | [recon](BAS/scenario-01-recon/) |
| 2 | [Druk verkeer bij het aanmelden](Assignments/02-noisy-logins.md) | [en](Assignments/02-noisy-logins-en.md) | [password spray](BAS/scenario-02-password-spray/) |
| 3 | [Ticketoogst](Assignments/03-ticket-harvest.md) | [en](Assignments/03-ticket-harvest-en.md) | [kerberoasting](BAS/scenario-03-kerberoasting/) |
| 4 | [Blijven plakken](Assignments/04-staying-power.md) | [en](Assignments/04-staying-power-en.md) | [persistence](BAS/scenario-04-persistence/) |
| 5 | [Naar het kroonjuweel](Assignments/05-reaching-the-crown-jewels.md) | [en](Assignments/05-reaching-the-crown-jewels-en.md) | [lateral movement](BAS/scenario-05-lateral-movement/) |
| 6 | [Een grootschalige inbraak](Assignments/06-full-scale-intrusion.md) | [en](Assignments/06-full-scale-intrusion-en.md) | [Conti capstone](BAS/scenario-06-conti/) |

Start with [`BAS/README.md`](BAS/README.md) for lab setup, PurpleSharp install
notes, and Splunk guidance.
