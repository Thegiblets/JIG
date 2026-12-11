# JIG

**Deterministic by design.** A rule engine you can audit: rules decide, nothing authorises itself, and every decision can be replayed.

**Status: being rebuilt.** This is the official version of [JIG](https://github.com/JamesTheGiblet/JIG), rebuilt from scratch under [Mark, Cut, Show](https://github.com/Thegiblets/mark-cut-show) after it passed [Lens Review](https://github.com/Thegiblets/lens-review/blob/main/reviews/2026-12-10-JIG.md). All 5 phases are built: capsules and signing; the condition language, rule engine, constraints and goals; the hash-chained journal with verify, replay, anchors and author approvals; the command line with a tour; and [jig-verify](https://github.com/Thegiblets/jig-verify), an independent checker in its own repo. CI runs on Windows, macOS and Linux. The original's eight example journals verify and replay byte for byte. The [project record](docs/project-record.md) sets the scope and limits (a smaller first version by 2026-12-17), and the [engineering plan](docs/engineering-plan.md) sets the requirements and phases.

Needs Python 3.11+ and `pip install cryptography`.

## Try it

```
python demo/tour.py
```

The five-minute tour works in a temporary folder, using throwaway demo keys, and deletes it afterwards. It sets up hydration rules, reports drinks, has a typo rejected, then tampers with the journal and shows `verify` and an anchor catching it.

## Use it

```
python -m jig init                                   # folder, keys, first entry (default ~/.jig, or --home DIR)
python -m jig new                                    # list templates
python -m jig new at-most -f name=Max -f fact=me.water_ml -f limit=6000 -o max.json
python -m jig add max.json                           # admit a rule, constraint or goal
python -m jig observe --fact me.drank_ml=500         # report facts: one cycle
python -m jig state | log | explain SEQ | anchor
python -m jig verify [--anchor LINE] | replay        # check the journal
python -m jig retire ID --reason TEXT
```

**Keys:** `init` writes an author key and an engine key to `keys/` inside the JIG folder. They aren't encrypted in this version, so keep that folder private, and never commit it. **Your data:** the journal records whatever facts you report, so it may hold personal data. Back up the folder yourself, and keep anchors somewhere else.

## Test it

```
python -m unittest discover -s tests -t .
```

`python tools/make_tamper_set.py OUT` builds the shared tamper set: a clean journal and 25 tampered copies, with the error code and entry each must give. JIG's tests and [jig-verify](https://github.com/Thegiblets/jig-verify)'s tests check the same file, and CI fails if the two drift apart.

The original stays on JamesTheGiblet as the archived source.

## Licence

MIT for code, CC BY 4.0 for everything else. See [LICENSE](LICENSE).
