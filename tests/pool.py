"""Practice only: collects every AI's paths once and has every single path judged once, so ways of combining them can be compared on the same data.
    python3 tests/pool.py OUT.json [how many at once]"""
import concurrent.futures as cf, json, random, sys, threading, time
from pathlib import Path
sys.path[:0] = [str(Path(__file__).parent)]
import score, practice, brain, facts as F
WHO = ["claude sonnet low", "claude haiku low", "claude opus low", "claude sonnet medium"]; PLAIN = ["claude sonnet", "claude haiku"]; JUDGES = ["claude sonnet", "claude opus"]; LOCK = threading.Lock(); S, L, O = brain.S, brain.L, brain.O


def collect(c):
    t = score.truth(c, "claude opus")
    if "not determinable" in t["idea"].lower() or "no solution" in t["idea"].lower(): return None
    files = [g for g in c["given"] if Path(g).name not in t["not_given"]] or c["given"]; facts = F.study(files); inside = F.peek(files); gist = t["title"] + ". " + t["said"]; text = brain.prompt(gist, facts, inside); out = {"at": c["given"][0], "kind": c["kind"], "truth": t, "book": brain.B.moves(gist, facts), "said": {}, "when": {}, "plain": {}}
    def one(a): t0 = time.time(); got, at = [], []; brain.one(a, text, lambda _, g: (got.__setitem__(slice(None), g), at.append(round(time.time() - t0, 1))), 90); return a, brain.fits({"paths": got}, facts, inside), at
    with cf.ThreadPoolExecutor(6) as x:
        said = [x.submit(one, a) for a in WHO]; plain = {a: x.submit(score.plain, a, c, t, files) for a in PLAIN}
        for j in said: a, got, at = j.result(); out["said"][a] = got; out["when"][a] = at
        for a, j in plain.items(): out["plain"][a] = j.result()
    pool = [("book", i, {"name": m["name"], "idea": m["why"], "check": m["check"]}) for i, m in enumerate(out["book"][:5])] + [(a, i, p) for a, l in out["said"].items() for i, p in enumerate(l)] + [("plain " + a, i, p) for a, l in out["plain"].items() for i, p in enumerate(l)]; random.Random(t["idea"]).shuffle(pool)
    ask = "You judge hints for a puzzle. THE IDEA THAT REALLY SOLVES IT:\n" + t["idea"] + "\n\nBelow are proposed ways, each on its own. Give the numbers of all that are RIGHT. A way is right if someone who follows it would be led to that idea. It has to name the actual technique or lead straight to it. General advice such as looking closer at the file, reading the metadata when that isn't the idea, or running all the usual tools is wrong. right is empty if none fits.\n\n" + "\n".join(f"{n}. {p['name']}: {p['idea']} First look: {p['check']}" for n, (_, _, p) in enumerate(pool, 1))
    votes = [set(score.ask(j, ask, O(right=L({"type": "integer"})))["right"]) for j in JUDGES]; out["right"] = [[a, i] for n, (a, i, _) in enumerate(pool, 1) if all(n in v for v in votes)]; out["split"] = len(votes[0] ^ votes[1]); return out


if __name__ == "__main__":
    out = Path(sys.argv[1]); done = json.loads(out.read_text()) if out.is_file() else []; have = {d["at"] for d in done}; todo = [c for c in practice.all_() if c["given"][0] not in have]; random.Random(7).shuffle(todo)
    def go(c):
        try: d = collect(c)
        except Exception as e: print("FAILED", c["name"], type(e).__name__, str(e)[:120], flush=True); return
        if not d: print("no solution written down:", c["name"], flush=True); return
        with LOCK: done.append(d); out.write_text(json.dumps(done, ensure_ascii=False)); r = d["right"]; print(f"{d['truth']['title'][:30]:30}", {a: sorted(i + 1 for b, i in r if b == a) for a in dict.fromkeys(b for b, _ in r)}, "judges differ on", d["split"], flush=True)
    with cf.ThreadPoolExecutor(int((sys.argv + ["4"])[2])) as x: list(x.map(go, todo))
