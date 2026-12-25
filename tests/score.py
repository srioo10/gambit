"""Counts how often the right path is in the first three.
    python3 tests/score.py practice|sealed OUT.json [how many at once]     agents: GAMBIT_AGENT, judges: JUDGES, both lists with ;"""
import concurrent.futures as cf, json, os, random, re, subprocess, sys, threading, time
from pathlib import Path
HERE = Path(__file__).parent; sys.path[:0] = [str(HERE.parent), str(HERE)]
import agents, brain, facts as F
S, L, O = brain.S, brain.L, brain.O; LOCK = threading.Lock()
TRUTH = O(idea=S, title=S, said=S, not_given=L(S)); WANT = O(sets=L(O(set=S, right=L({"type": "integer"}), why=S)))


def ask(agent, prompt, shape, limit=120):
    extra = ""
    for t in range(4):
        try: text = agents.run(agent, prompt + "\n\nReply with one JSON object and nothing else, in exactly this shape:\n" + json.dumps(agents.sample(shape)) + extra, None, limit)
        except (subprocess.TimeoutExpired, OSError): continue
        got = agents.parse(text); bad = agents.wrong(got, shape) if got is not None else "not JSON"
        if not bad: return got
        extra = f"\n\nYour last answer didn't fit: {bad}. Send it again."; time.sleep(2 * t)
    raise RuntimeError(f"{agent}: {bad if text else 'no answer'}")


def truth(c, judge):
    docs = "\n\n".join(f"=== {Path(d).name} ===\n{Path(d).read_text(errors='replace')[:9000]}" for d in c["docs"])[:24000]
    return ask(judge, "Below is everything the makers wrote about one capture-the-flag puzzle, with the solution. Give back:\n- idea: the one idea that opens it, in one exact sentence. If it has several steps, the step you have to see first, and then the main one\n- title: the title the players saw\n- said: the description the players saw, word for word, without hints, points, flag, links to files, author or the event's name\n- not_given: names of files from this list that the players surely did NOT get (solutions, flags, source of the generator), else empty: " + ", ".join(Path(g).name for g in c["given"]) + "\n\n" + docs, TRUTH)


def plain(agent, c, t, files):
    """The same AI without gambit: the story, the file names, and what `file` says."""
    kinds = subprocess.run(["file", "-b", *files], capture_output=True, text=True, timeout=20).stdout.splitlines(); shape = O(paths=L(O(name=S, idea=S, check=S)))
    return ask(agent, "I'm playing a legal capture-the-flag game. What are the 3 most likely ways to solve this challenge, the best first? One way per entry.\n\n" + f"{t['title']}\n{t['said']}\n\nFiles:\n" + "\n".join(f"{Path(f).name}: {k[:200]}" for f, k in zip(files, kinds)), shape)["paths"][:3]


def judge(who, t, sets):
    names = list(sets); random.Random(t["idea"]).shuffle(names); show = lambda ps: "\n".join(f"  {i}. {p['name']}: {p['idea']} First look: {p['check']}" for i, p in enumerate(ps[:3], 1))
    got = ask(who, "You judge hints for a puzzle. THE IDEA THAT REALLY SOLVES IT:\n" + t["idea"] + "\n\nBelow are sets of up to three proposed ways. For each set, give the numbers of the ways that are RIGHT. A way is right if someone who follows it would be led to that idea. It has to name the actual technique or lead straight to it. General advice such as looking closer at the file, reading the metadata when that isn't the idea, or running all the usual tools is wrong. right is empty if none fits.\n\n" + "\n\n".join(f"SET {chr(65 + i)}\n{show(sets[n]) or '  (nothing)'}" for i, n in enumerate(names)), WANT)
    by = {s["set"].strip().upper()[-1:]: [x for x in s["right"] if 1 <= x <= 3] for s in got["sets"]}; return {n: by.get(chr(65 + i), []) for i, n in enumerate(names)}


def play(c, who, judges):
    t = truth(c, judges[0]); out = {"name": t["title"], "kind": c["kind"], "idea": t["idea"], "times": {}}; files = [g for g in c["given"] if Path(g).name not in t["not_given"]] or c["given"]; sets = {}; t0 = time.time(); last = None
    for facts, ps, by in brain.paths(t["title"] + ". " + t["said"], files, who):
        if not by: out["times"]["book"] = round(time.time() - t0, 2); sets["book"] = ps[:3]
        elif "first" not in out["times"]: out["times"]["first"] = round(time.time() - t0, 1)
        last = ps
    out["times"]["all"] = round(time.time() - t0, 1); sets["gambit"] = last[:3]; out["list"] = last[:6]; out["facts"] = [f"{f['tag']}: {f['text']}" for f in facts][:30]
    with cf.ThreadPoolExecutor(4) as x: sets |= {"plain " + a: j.result() for a, j in {a: x.submit(plain, a, c, t, files) for a in who}.items()}
    votes = [judge(j, t, sets) for j in judges]; out["right"] = {n: sorted(set.intersection(*(set(v[n]) for v in votes))) for n in sets}; out["votes"] = votes; out["sets"] = {n: [p["name"] for p in ps[:3]] for n, ps in sets.items()}; return out


def tell(done):
    n = len(done); names = list(done[0]["right"]) if done else []; print(f"\n{n} challenges, right path in the first three:"); [print(f"  {k:24} {sum(bool(d['right'].get(k)) for d in done):3}   first place: {sum(1 in d['right'].get(k, []) for d in done)}") for k in names]
    t = sorted(d["times"]["book"] for d in done); f = sorted(d["times"].get("first", 99) for d in done); print(f"  first paths after {t[n // 2]} s (within 1 s: {sum(x <= 1 for x in t)} of {n}), first path from an AI after {f[n // 2]} s, all done after {sorted(d['times']['all'] for d in done)[n // 2]} s (middle values)")


if __name__ == "__main__":
    what, out, many = sys.argv[1], Path(sys.argv[2]), int((sys.argv + ["4"])[3]); who = agents.agents()[:brain.ATONCE]; judges = [j.strip() for j in os.environ.get("JUDGES", "claude sonnet").split(";")]
    if what == "practice": import practice; list_ = practice.all_(); random.Random(7).shuffle(list_); list_ = list_[:int(os.environ.get("N", "24"))]
    else: home = Path.home() / ".cache/ctf-table/sealed"; list_ = [{**c, "docs": [str(home / d) for d in c["docs"]], "given": [str(home / g) for g in c["given"]]} for c in json.loads((home / "drawn.json").read_text())]
    done = json.loads(out.read_text()) if out.is_file() else []; todo = [c for c in list_ if c["given"][0] not in {d["at"] for d in done}]
    def go(c):
        try: d = {**play(c, who, judges), "at": c["given"][0]}
        except Exception as e: print("FAILED", type(e).__name__, str(e)[:150], flush=True); return
        with LOCK: done.append(d); out.write_text(json.dumps(done, indent=1, ensure_ascii=False)); print(f"{d['name'][:34]:34} " + "  ".join(f"{k.replace('plain claude', 'plain')}:{'yes' if v else '-'}" for k, v in d["right"].items()) + f"  {d['times']}", flush=True)
    with cf.ThreadPoolExecutor(many) as x: list(x.map(go, todo))
    tell(done)
