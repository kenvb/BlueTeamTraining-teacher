# Assignment 06 — A full-scale intrusion (capstone)

## Scenario

Domain: `lab.local`. You're on the SOC team, and this is the big one.

Over a single period, one workstation set off a scatter of alerts — some the
team waved away at the time, others nobody got to. Now management is worried this
wasn't noise: they think an attacker may have been on that machine for a while,
working through a plan, and they want the **whole story**, start to finish.

This isn't one trick to spot. It's a chain of activity — the attacker looked
around, made changes to the machine, went after credentials, reached further
into the network, and set things up to keep their access. Your job is to
reconstruct that chain.

All hosts — client **and** the domain controller — forward their logs to Splunk.

## Your task

Reconstruct the intrusion as a **timeline** and write it up as an incident
report. Work towards answering:

1. Which machine was **patient zero**, and roughly when did the activity start
   and end?
2. What did the attacker do **first** to understand where they'd landed?
3. What changes did they make to the machine itself — to its defences, its
   accounts, or its running programs?
4. Is there any sign they went after **credentials**?
5. Did the activity stay on one machine, or did it **reach another host**? Which
   one, and how?
6. What did they leave behind so they could **come back later**?
7. Put it in order: what's the sequence of events, and what would you tell
   management about how serious this is and what to do now?

## Rules of engagement

- No event IDs, no pre-built searches. You connect everything yourself.
- This is a **multi-stage, multi-host** investigation — far bigger than the
  earlier exercises. Expect several distinct phases and evidence in more than one
  log and on more than one machine.
- Build a timeline as you go. The individual actions matter less than the
  **story they tell in order**.
- Don't get hung up on finding the attacker's tool — focus on what the activity
  *did*, the way you would in a real intrusion where you never get handed the
  binary.

## Hints (only if you're stuck)

<details>
<summary>Nudge 1</summary>

Think back to the earlier exercises. You've seen most of these moves before, one
at a time: reconnaissance, persistence, reaching the domain controller, going
after credentials. This time they happen **together, in sequence**, on the same
machine. Find one phase, then look just before and just after it in time.
</details>

<details>
<summary>Nudge 2</summary>

Anchor on a few unmistakable events — a new account appearing, a scheduled task
being created, security tooling being changed, something touching the credential
store — then expand outward in time from each to fill in the rest of the story.
</details>
