"""Your own notes and writeups: which part of them fits a path, and the commands you used there. No AI, and nothing leaves the laptop."""
import collections, json, math, os, re, textwrap, threading, time
from pathlib import Path

VAULT = Path(os.environ.get("GAMBIT_NOTES", Path.home() / "Desktop/Projects/root/obs")); LOCK = threading.Lock(); index = {"at": 0, "parts": [], "common": collections.Counter()}
SKIP = {"themes", "Templates", "archetypes", "inkling"}; OWN = re.compile(r"writeup|ctf|^gambit/", re.I); DULL = set("the and you your for that this with from are was not but can has have had its into out one two what when which then than there their they them will use used using like just also only very any all get got let see how why who where file files flag challenge first here same more some make made look".split())


def words(t): return {re.sub(r"(?:ing|ed|es|s)$", "", w) for w in re.findall(r"[a-z][a-z0-9_+]{2,}", re.sub(r"!\[\[.*?\]\]|https?://\S+", " ", t.lower())) if w not in DULL}


def commands(text):
    """The commands in a piece of a note: lines after a $, shell and Python blocks, and commands inside a sentence. Output and diagrams stay out."""
    out, typed_ = [], []
    for kind, block in re.findall(r"^[ \t]*```(\w*)[^\n]*\n(.*?)^[ \t]*```", text, flags=re.S | re.M):
        block = textwrap.dedent(block).strip("\n"); typed = re.findall(r"^\$ (.+)$", block, flags=re.M)
        if typed: typed_ += typed
        elif kind in ("bash", "sh", "shell", "zsh", "console", "python", "py") and block.strip(): out.append(block)
    return typed_ + out + [c for c in re.findall(r"(?<!`)`([^`\n]+)`(?!`)", re.sub(r"(?ms)^[ \t]*```.*?^[ \t]*```", "", text)) if re.match(r"(?:\./)?[a-z][\w.+-]+ +(?:-|\S*[./|<>\"'])", c)]


def read():
    """Every note cut at its headings. A writeup also counts as a whole, because its title says what it was about."""
    parts = []
    for f in sorted(VAULT.rglob("*.md")) if VAULT.is_dir() else []:
        rel = f.relative_to(VAULT)
        if any(p.startswith(".") or p in SKIP for p in rel.parts) or f.name == "CLAUDE.md": continue
        text = re.sub(r"\A---\n.*?\n---\n|<!--.*?-->", "", f.read_text(errors="ignore"), flags=re.S); title = (re.search(r"^# (.+)$", text, re.M) or [0, f.parent.name if f.stem in ("README", "WRITEUP") else f.stem])[1]; fence, head, body, here = False, "", [], []
        for line in [*text.splitlines(), "# "]:
            if line.lstrip("> ").startswith("```"): fence = not fence
            if not fence and (m := re.match(r"#{1,4} (.*)", line)):
                raw = "\n".join(body); plain = " ".join(" ".join(l for l in body if not re.search(r"\*e\.g\.|^\s*[-*>|\s]*$|# command ", l)).split())
                if len(plain.split()) > 20: here.append({"file": rel.with_suffix("").as_posix(), "title": title, "head": head, "words": words(f"{title} {head} {plain}"), "code": commands(raw)})
                head, body = re.sub(r"[#|^\[\]`]", "", m[1]).strip(), []
            else: body.append(line)
        if rel.parts[0] == "gambit" and not any(h["code"] for h in here): continue      # gambit's own first draft teaches nothing until you put your commands in
        if here and OWN.search(rel.as_posix()): here.append({"file": here[0]["file"], "title": title, "head": "", "words": set().union(*(h["words"] for h in here)), "code": [c for h in here for c in h["code"]], "whole": True})
        parts += here
    return parts


def find(text, files=(), n=2):
    """The parts of your notes closest to a path, with their commands. Where a command names the old file, this challenge's file goes in."""
    with LOCK:
        if time.time() - index["at"] > 60: index["parts"] = read(); index["common"] = collections.Counter(w for p in index["parts"] for w in p["words"]); index["at"] = time.time()
        parts, common = index["parts"], index["common"]
    mine = words(text); size = len(parts) or 1; found = []
    for p in parts:
        both = {w for w in mine & p["words"] if common[w] <= max(4, size * .12)}; score = sum(math.log(size / common[w]) for w in both) / (1 + len(p["words"]) / 220) ** .5 * (1.12 if p.get("whole") else 1)
        if len(both) >= 3 and score > (9 if p.get("whole") or OWN.search(p["file"]) else 13): found.append((score, p, sorted(both, key=lambda w: common[w])[:4]))
    out = []
    for score, p, why in sorted(found, key=lambda x: -x[0]):
        if any(o["title"] == p["title"] for o in out): continue
        own = bool(OWN.search(p["file"])); code = []      # from plain notes only the commands that have to do with this path
        for c in p["code"] if own else [c for c in p["code"] if words(c) & mine]:
            old = re.findall(r"(?<![\w/.-])[\w-]+\.(?:img|png|jpe?g|zip|pcap(?:ng)?|txt|bin|wav|pdf|py|gz|db|sqlite|exe)\b", c); new = next((f for f in files if old and Path(f).suffix.lower() == Path(old[0]).suffix.lower()), None)
            code.append(c.replace(old[0], new) if new and "\n" not in c else c)
        if own or code: out.append({"title": p["title"], "head": p["head"], "link": f"obsidian://open?vault={VAULT.name}&file={p['file']}", "commands": [{"text": c} for c in dict.fromkeys(code)][:8], "why": why, "score": round(score * (1.5 if own else 1), 1)})
        if len(out) == n + 2: break
    return sorted(out, key=lambda o: -o["score"])[:n]


if __name__ == "__main__":
    import sys
    t = time.time(); r = find(" ".join(sys.argv[1:]), ["evidence.img"]); print(f"{(time.time() - t) * 1000:.0f} ms, {len(index['parts'])} parts"); t = time.time(); find("again deleted files"); print(f"again {(time.time() - t) * 1000:.1f} ms"); print(json.dumps(r, indent=1)[:1800])
