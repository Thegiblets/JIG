# JIG

**Deterministic by design.** A rule engine you can audit: rules decide, nothing authorises itself, and every decision can be replayed.

**Status: being rebuilt.** This is the official version of [JIG](https://github.com/JamesTheGiblet/JIG), rebuilt from scratch under [Mark, Cut, Show](https://github.com/Thegiblets/mark-cut-show) after it passed [Lens Review](https://github.com/Thegiblets/lens-review/blob/main/reviews/2026-12-10-JIG.md). Phase 1 of 5 is built: capsules, IDs, signing and trusted authors. The [project record](docs/project-record.md) sets the scope and limits (a smaller first version by 2026-12-17), and the [engineering plan](docs/engineering-plan.md) sets the requirements and phases.

Run the tests with `python -m unittest discover -s tests -t .` (needs Python 3.11+ and `pip install cryptography`).

The original stays on JamesTheGiblet as the archived source.

## Licence

MIT for code, CC BY 4.0 for everything else. See [LICENSE](LICENSE).
