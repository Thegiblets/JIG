# Project record: JIG

Mark It Out v0.2, section 8. 2026-12-10.

| Field | Entry |
| --- | --- |
| Project | JIG, rebuilt on Thegiblets. First version: v1.0.0. |
| What it is and who it's for | A deterministic rule engine you can audit: signed rules, a signed hash-chained journal of every decision, and replay. For James Gilbert and his peers, as the flagship of his portfolio. |
| Type (personal, portfolio, business) | Portfolio |
| Kind, if personal (tool, experiment, learning, creative) | Not personal |
| Evidence for that type | Named audience: James Gilbert and his peers, on github.com/Thegiblets. Passed [Lens Review](https://github.com/Thegiblets/lens-review/blob/main/reviews/2026-12-10-JIG.md) on 2026-12-10. |
| Consequence class (C0–C3) and why | C1, material. If it fails, a decision record is wrong or can't be checked, and time is lost finding out. It isn't used for money, safety or anyone else's data. If it ever is, the class goes up and comes back here. |
| Uses AI? (if yes, SYW reference) | Yes, to help rebuild it. Light records per Show Your Working at C1: a short use record per session. |
| Documents needed | Project record (this), brief, README; and, as a portfolio piece, an architecture overview, decision records, test evidence and a case study. |
| Hours, budget and stop point | One week, to **2026-12-17**. No budget: £0. Stop point: 2026-12-17, when the smaller first version is on Thegiblets and its tests pass on a fresh clone; if not, a new verdict. |
| What users must be able to do without help | Install it, write a rule from a template, report a fact, see the decision and why, and check the journal with jig-verify. |
| Ownership and licences checked | Own time, own kit, own earlier work (the original JIG). MIT for code, CC BY 4.0 for everything else. Uses `cryptography` (Apache 2.0 / BSD). |
| Verdict (build, change, park, stop) | **Build** |
| If parked, what would restart it | Not parked |
| Signed by and date | James Gilbert, 2026-12-10: Lens Review pass, then type, limits, scope and licence given in an AI-assisted session and recorded by the assistant at his instruction. |
| Next review | 2026-12-17, the stop point |

## Scope of the first version

Smaller than the original v0.19, smallest working version first (Cut to the Line, E2):

- **In:** capsules (observation, rule, constraint, goal), signing and checking, the rule engine and cycle, the hash-chained journal with replay, a small command line, and the tour as `demo/`.
- **Separate repo:** jig-verify, rebuilt alongside so it never shares code with JIG.
- **Later:** the web app, the 10 templates beyond a first few, lint, anchors beyond the basics, and the remaining commands.

## Clashes

syw-health-checker's stop point is 2026-12-15, inside this week. Its remaining work (user test, sign-offs, four portfolio documents) gets less time because of this.
