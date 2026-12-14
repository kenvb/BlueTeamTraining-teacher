# Opdracht 06 — Een grootschalige inbraak (eindopdracht)

## Scenario

Domein: `lab.local`. Je zit in het SOC-team, en dit is de grote.

In één periode zette één werkstation een reeks alarmen af — sommige wuifde het
team toen weg, aan andere kwam niemand toe. Nu maakt het management zich zorgen
dat het geen ruis was: ze denken dat een aanvaller een tijd op die machine zat,
een plan afwerkte, en ze willen het **volledige verhaal**, van begin tot eind.

Dit is niet één trucje dat je moet spotten. Het is een kéten van activiteit — de
aanvaller keek rond, maakte wijzigingen aan de machine, ging achter
inloggegevens aan, reikte dieper het netwerk in, en richtte zaken in om zijn
toegang te behouden. Jouw taak is die keten te reconstrueren.

Alle hosts — de client **én** de domeincontroller — sturen hun logs door naar
Splunk.

## Je opdracht

Reconstrueer de inbraak als een **tijdlijn** en schrijf ze uit als een
incidentrapport. Werk toe naar antwoorden op:

1. Welke machine was **patiënt nul**, en wanneer begon en eindigde de activiteit
   ongeveer?
2. Wat deed de aanvaller **eerst** om te begrijpen waar hij beland was?
3. Welke wijzigingen bracht hij aan de machine zelf aan — aan de verdediging, de
   accounts, of de draaiende programma's?
4. Zijn er aanwijzingen dat hij achter **inloggegevens** aan ging?
5. Bleef de activiteit op één machine, of reikte ze naar een **andere host**?
   Welke, en hoe?
6. Wat liet hij achter om **later terug te kunnen keren**?
7. Zet het op volgorde: wat is de opeenvolging van gebeurtenissen, en wat zou je
   het management vertellen over hoe ernstig dit is en wat er nu moet gebeuren?

## Spelregels

- Geen event-ID's, geen kant-en-klare zoekopdrachten. Jij legt alle verbanden
  zelf.
- Dit is een onderzoek over **meerdere fases en meerdere hosts** — veel groter
  dan de vorige oefeningen. Verwacht verschillende fases en bewijs in meer dan
  één log en op meer dan één machine.
- Bouw gaandeweg een tijdlijn op. De losse acties zijn minder belangrijk dan het
  **verhaal dat ze op volgorde vertellen**.
- Blijf niet hangen op het vinden van de tool van de aanvaller — focus op wat de
  activiteit *deed*, zoals je in een echte inbraak zou doen, waar je de binary
  nooit cadeau krijgt.

## Hints (enkel als je vastzit)

<details>
<summary>Duwtje 1</summary>

Denk terug aan de vorige oefeningen. De meeste van deze bewegingen heb je al één
voor één gezien: verkenning, persistentie, de domeincontroller bereiken, achter
inloggegevens aan gaan. Deze keer gebeuren ze **samen, na elkaar**, op dezelfde
machine. Vind één fase, en kijk dan net ervóór en net erná in de tijd.
</details>

<details>
<summary>Duwtje 2</summary>

Anker op een paar onmiskenbare gebeurtenissen — een nieuw account dat opduikt,
een geplande taak die wordt aangemaakt, beveiligingssoftware die wordt gewijzigd,
iets dat de credential-opslag aanraakt — en werk vanuit elk daarvan in de tijd
naar buiten om de rest van het verhaal in te vullen.
</details>
