"""The practice challenges, as a list: where they are, what the players saw, what they got, and the solutions."""
import json, re
from pathlib import Path
HOME = Path.home() / ".cache/ctf-table/practice"

def all_():
    out = []
    for c in sorted((HOME / "athena-ctf-2026-challs").iterdir()):
        f = [x for x in (c / "files").rglob("*") if x.is_file() and x.name != "README.md"] if (c / "files").is_dir() else []; w = list((c / "writeup").rglob("*.md")) if (c / "writeup").is_dir() else []
        if not f or not w: continue
        t = (c / "README.md").read_text(); d = re.search(r"## Description\s+(.*?)\n## ", t, re.S); k = re.search(r"\*\*Category:\*\* *(\w+)", t)
        if k[1] in ("CRYPTO", "FORENSICS", "REV", "MISC", "OT"): out.append({"name": c.name.replace("_", " "), "kind": k[1].lower(), "said": d[1].strip(), "given": [str(x) for x in f], "docs": [str(x) for x in w]})
    for k in ("crypto", "forensics", "misc", "rev", "steg"):
        for c in sorted((HOME / "PeCanCTF-2026-Public" / k).iterdir()):
            if not (c / "challenge.yml").is_file(): continue
            y = (c / "challenge.yml").read_text(); f = re.search(r"^files:\n((?:\s*- .*\n?)+)", y, re.M); d = re.search(r"^description: *\|?-?\n?((?:.*\n)*?)(?=^\w+:)", y, re.M); n = re.search(r"^name: *(.+)", y, re.M); g = [c / x.strip().strip("\"'") for x in re.findall(r"- (.*)", f[1])] if f else []; g = [x for x in g if x.is_file()]; w = [x for x in c.iterdir() if re.search(r"^(write.?up|readme)\.md$", x.name, re.I)]
            if g and w and sum(len(x.read_text()) for x in w) > 150: out.append({"name": n[1].strip("\"'"), "kind": k, "said": d[1].strip() if d else "", "given": [str(x) for x in g], "docs": [str(x) for x in w]})
    return out

if __name__ == "__main__":
    import sys, time; sys.path.insert(0, str(Path(__file__).parent.parent)); import facts
    for c in all_():
        t = time.time(); rows = facts.study(c["given"]); ms = (time.time() - t) * 1000; print(f"\n## {c['name']} ({c['kind']}) {ms:.0f} ms"); [print("  ", "*" * r["weight"], r["tag"], "|", r["file"][-28:], r["text"][:170]) for r in sorted(rows, key=lambda r: -r["weight"])[:9]]
