"""A five-minute tour of JIG, run from a fresh clone: python demo/tour.py

It works in a new temporary folder, using only the `jig` command line, and
deletes the folder at the end. Pass --no-pause to run straight through, or
--keep to keep the folder and look at it afterwards.

The keys it makes are DEMO KEYS: throwaway, in the temporary folder only.
"""

import argparse
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from jig.cli import main  # noqa: E402

TIME = "2026-12-11T{}:00Z"


def run(home, *argv):
    print("\n$ jig " + " ".join(argv))
    code = main(["--home", str(home), *argv])
    if code:
        print(f"(exit code {code})")
    return code


def say(text, pause):
    print("\n" + "-" * 60 + "\n" + text)
    if pause:
        input("[Enter to continue] ")


def tour(pause, keep):
    home = Path(tempfile.mkdtemp(prefix="jig-tour-"))
    caps = home.parent / (home.name + "-capsules")
    caps.mkdir()
    try:
        say("1. Make a JIG folder: two DEMO keys (author and engine) and the first journal entry.", pause)
        run(home, "init")

        say("2. Write the rules as signed capsules, from templates, and admit them.\n"
            "   Hydration: start at 0 ml, add each drink, never over 6000 ml, aim for 2000 ml.", pause)
        made = {
            "start": ["default", "name=Start at zero", "fact=me.water_ml"],
            "add": ["add-input", "name=Add each drink", "total=me.water_ml", "input=me.drank_ml"],
            "max": ["at-most", "name=No more than 6 litres", "fact=me.water_ml", "limit=6000"],
            "goal": ["at-least", "name=Two litres a day", "fact=me.water_ml", "target=2000"],
        }
        for name, (template, *fields) in made.items():
            argv = ["new", template, "-o", str(caps / f"{name}.json")]
            for field in fields:
                argv += ["-f", field]
            run(home, *argv)
        for name in made:
            run(home, "add", str(caps / f"{name}.json"))

        say("3. Report drinks. Each report is one cycle: rules fire, constraints and goals are checked.", pause)
        run(home, "observe", "--fact", "me.drank_ml=500", "--at", TIME.format("09:00"))
        run(home, "observe", "--fact", "me.drank_ml=750", "--at", TIME.format("12:30"))

        say("4. A typo: 9000 ml instead of 900. The 6-litre constraint rejects the whole cycle.\n"
            "   The attempt is still journaled, but nothing changes.", pause)
        run(home, "observe", "--fact", "me.drank_ml=9000", "--at", TIME.format("15:00"))
        run(home, "state")
        run(home, "observe", "--fact", "me.drank_ml=900", "--at", TIME.format("15:01"))
        run(home, "state")

        say("5. Every decision can be explained (here, the rejected typo), and the whole\n   history replayed byte for byte.", pause)
        run(home, "log")
        run(home, "explain", "7")
        run(home, "replay")

        say("6. Take an anchor: a short line to keep somewhere this computer can't edit.", pause)
        print("\n$ jig anchor")
        lines = []
        main(["--home", str(home), "anchor"], out=lambda text: (lines.append(text), print(text)))
        anchor = lines[0]

        say("7. Now tamper: change the 750 ml drink to 75 in the journal file, as an attacker would.", pause)
        # Tamper with a copy, so a folder kept with --keep stays valid.
        clean, home = home, home.parent / (home.name + "-tampered")
        shutil.copytree(clean, home)
        path = home / "journal.jsonl"
        data = path.read_bytes()
        path.write_bytes(data.replace(b'"v":750', b'"v":75', 1))
        run(home, "verify")

        say("8. A cleverer attacker cuts the last entries off, so the chain still checks out.\n"
            "   Only the anchor, kept elsewhere, catches it.", pause)
        path.write_bytes(b"".join(line + b"\n" for line in data.split(b"\n")[:-1][:8]))
        run(home, "verify")
        run(home, "verify", "--anchor", anchor)

        say("That's the tour. Rules are signed, every cycle is journaled, and the journal\n"
            "can be checked by anyone: tampering shows, and anchors catch what's cut off.", False)
    finally:
        folders = [p for p in (caps.parent / caps.name.replace("-capsules", ""), caps,
                               caps.parent / caps.name.replace("-capsules", "-tampered")) if p.exists()]
        if keep:
            print("\nKept: " + ", ".join(str(p) for p in folders))
        else:
            for p in folders:
                shutil.rmtree(p, ignore_errors=True)


if __name__ == "__main__":
    options = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    options.add_argument("--no-pause", action="store_true")
    options.add_argument("--keep", action="store_true")
    a = options.parse_args()
    tour(not a.no_pause, a.keep)
