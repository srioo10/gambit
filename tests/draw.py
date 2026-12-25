"""Draws the 20 sealed challenges. Prints only how many there are per kind, so nobody gets to see them."""
import json, random, re, sys
from collections import Counter
from pathlib import Path

HOME = Path.home() / ".cache/ctf-table/sealed"
KINDS = {"cryptography": "crypto", "crypto": "crypto", "forensics": "forensics", "steg": "stego", "reverse engineering": "rev", "rev": "rev", "network": "network", "miscellaneous": "misc", "misc": "misc"}
NOTES = re.compile(r"(readme|write.?up|solution|solve|sol|hint|flag|challenge\.(ya?ml|json|toml)|checklist|\.git|dockerfile|makefile)", re.I)


def found():
    for event in ("HI-Cyber-Con-2026-CTF", "WolvCTF-2026-Challenges-Public"):
        for kind in sorted((HOME / event).iterdir()):
            if kind.name.lower() not in KINDS: continue
            for c in sorted(kind.iterdir()):
                if not c.is_dir(): continue
                files = [f for f in c.rglob("*") if f.is_file() and not f.is_symlink()]; docs = [f for f in files if f.suffix.lower() in (".md", ".txt", ".yml", ".yaml", ".json") and re.search(r"readme|write.?up|solution|challenge\.", f.name, re.I)]
                given = [f for f in files if f not in docs and not any(NOTES.search(p) for p in f.relative_to(c).parts)]
                yield {"at": str(c.relative_to(HOME)), "kind": KINDS[kind.name.lower()], "docs": [str(f.relative_to(HOME)) for f in docs], "given": [str(f.relative_to(HOME)) for f in given]}


def razorhack():
    """Here the files the players got are in dist/, away from the solution."""
    for kind, name in {"cryptography": "crypto", "forensics": "forensics", "stego": "stego", "rev": "rev", "misc": "misc"}.items():
        for c in sorted((HOME / "razorhack-2026-challenges-public/challenges" / kind).iterdir()):
            files = [f for f in c.rglob("*") if f.is_file() and not f.is_symlink()]; docs = [f for f in files if f.name in ("README.md", "challenge.yml") or f.suffix == ".md" and "solution" in f.parts or f.name == "solve.py"]
            yield {"at": str(c.relative_to(HOME)), "kind": name, "docs": [str(f.relative_to(HOME)) for f in docs], "given": [str(f.relative_to(HOME)) for f in files if (c / "dist") in f.parents]}


if __name__ == "__main__":
    r = random.Random(2612); usable = lambda all_: [c for c in all_ if c["docs"] and c["given"] and len(c["given"]) <= 40]; pick = r.sample(usable(razorhack()), 14) + r.sample(usable(found()), 6)
    print("drawn:", dict(Counter(c["kind"] for c in pick)), "| files each:", sorted(len(c["given"]) for c in pick)); (HOME / "drawn.json").write_text(json.dumps(pick, indent=1))
