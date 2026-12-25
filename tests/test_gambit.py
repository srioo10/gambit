import http.client, io, json, os, random, struct, subprocess, sys, threading, time, urllib.parse, wave, zipfile, zlib
from pathlib import Path
import pytest
HERE = Path(__file__).parent; sys.path[:0] = [str(HERE.parent)]
import agents, brain, facts as F, ghidra, mine, moves


def png(w=40, h=30, extra=b"", rows=None, say=None):
    chunk = lambda k, d: struct.pack(">I", len(d)) + k + d + struct.pack(">I", zlib.crc32(k + d)); r = random.Random(1); raw = b"".join(b"\0" + bytes(r.randrange(256) for _ in range(w * 3)) for _ in range(rows or h))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + (chunk(b"tEXt", b"Comment\0" + say) if say else b"") + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"") + extra


def zipped(**files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z: [z.writestr(k.replace("_", "."), v) for k, v in files.items()]
    return b.getvalue()


def tags(tmp_path, name, data): f = tmp_path / name; f.write_bytes(data); return {r["tag"]: r["text"] for r in F.study([f])}


@pytest.mark.parametrize("name,data,tag", [
    ("a.png", png(extra=zipped(flag_txt="hi")), "appended"), ("b.png", png(rows=60), "taller"), ("c.png", png(say=b"look closer"), "note"),
    ("d.txt", b"ACGTTGCAACGTACGTTAGCATCG" * 3, "dna"), ("e.txt", b"VGhlIHNlY3JldCBpcyBpbiB0aGUgZ2FyZGVuIHNoZWQgMTIz", "base64"),
    ("f.txt", b"Launched 1969 on rocket ... .- - ..- .-. -. and came home", "morse"), ("g.txt", "plain\u200b\u200c\u200b\u200b\u200c\u200c text".encode(), "invisible"),
])
def test_sees_what_is_odd(tmp_path, name, data, tag): assert tag in tags(tmp_path, name, data)


def test_normal_things_are_not_odd(tmp_path):
    got = tags(tmp_path, "n.txt", b"Meet me at the station at nine. Bring the blue bag and wait... I will be there - promise. " * 4)
    assert not {"morse", "base64", "caesar", "vigenere", "invisible"} & set(got)
    assert not {"appended", "taller", "damaged", "note"} & set(tags(tmp_path, "n.png", png()))


def test_rsa_with_a_tiny_exponent(tmp_path):
    f = tmp_path / "o.txt"; f.write_text(f"n = {(2**521 - 1) * (2**607 - 1)}\ne = 3\nc = {12345678901234567890**3}\n"); facts = F.study([f]); first = moves.moves("small numbers", facts)[0]
    assert "exponent" in (first["name"] + first["why"]).lower() or "small" in first["name"].lower()


def test_broken_files_never_stop_it(tmp_path):
    r = random.Random(5); w = io.BytesIO(); v = wave.open(w, "wb"); v.setparams((1, 2, 8000, 0, "NONE", "")); v.writeframes(bytes(9000)); v.close(); good = [("a.png", png()), ("b.zip", zipped(a_txt="x" * 400, b_png=png())), ("c.wav", w.getvalue()), ("d.pdf", b"%PDF-1.4\n1 0 obj<</Type/Page>>stream\nabc\nendstream\n%%EOF"), ("e.bin", b"\x7fELF" + bytes(300)), ("f.json", b'{"a": [1, 2, {"n": 123}]}')]; files = []
    for i in range(48):
        n, b = good[i % len(good)]; b = bytearray(b)
        for _ in range(r.randrange(1, 12)): b[r.randrange(len(b))] = r.randrange(256)
        f = tmp_path / f"{i}{n}"; f.write_bytes(b[:r.randrange(1, len(b) + 1)]); files.append(f)
    for f in files: assert F.study([f]); F.peek([f])


def test_a_program_is_read_and_never_run(tmp_path):
    f = tmp_path / "p.sh"; f.write_text(f"#!/bin/sh\ntouch {tmp_path}/ran\n"); f.chmod(0o755); F.study([f]); F.peek([f]); assert not (tmp_path / "ran").exists()


def test_paths_need_a_real_fact():
    p = lambda **k: {"name": "Look at the tail", "idea": "Something is behind the end.", "facts": ["f1"], "check": "Look.", "move": "", **k}; facts = [{"id": "f1", "file": "a", "tag": "tail", "text": "x", "weight": 3}]
    got = brain.fits({"paths": [p(), p(facts=["f9"]), p(facts=[" F1 "], name="two-words"), p(facts=["inside"])]}, facts, ""); assert [x["name"] for x in got] == ["Look at the tail", "Two words"]


def test_reads_an_answer_that_is_still_being_written():
    p = {"name": "One", "idea": "Two } \" three", "facts": ["f1"], "check": "Four", "move": ""}; whole = json.dumps({"paths": [p, p, p]}); seen = [len(brain.written(whole[:i])) for i in range(len(whole) + 1)]; assert seen == sorted(seen) and seen[-1] == 3 and seen[len(whole) // 2] == 1


def test_the_same_idea_is_listed_once():
    p = lambda n, i: {"name": n, "idea": i, "facts": ["f1"], "check": "x", "move": "", "learn": ""}; a, b = p("Read the expected bytes at memcmp", "The program compares your input with memcmp, so stop there and read the bytes."), p("Break on memcmp and read expected bytes", "The program compares your input in one memcmp call, stop there and read.")
    got = brain.merge([], {"claude sonnet": [a, p("Odd tabs", "Whitespace at line ends is a code.")], "claude opus": [b]}); assert len(got) == 2 and got[0]["by"] == ["claude sonnet", "claude opus"]


def test_your_own_notes(tmp_path, monkeypatch):
    d = tmp_path / "ctf-writeups/a"; d.mkdir(parents=True); (d / "WRITEUP.md").write_text("# Lost disk\n\nThe image had a deleted inode in its journal, and the filesystem still listed the directory entry of the removed picture, so I recovered it with a tool for ext filesystems.\n\n```bash\n$ sometool -x disk.img\n```\n")
    for i in range(12): (tmp_path / f"n{i}.md").write_text(f"# Note {i}\n" + "cooking rice needs water and patience, stir the pot slowly until everything is soft and warm, then serve it in a bowl with some salt " * 2)
    monkeypatch.setattr(mine, "VAULT", tmp_path); mine.index["at"] = 0; got = mine.find("recover the deleted picture from the ext filesystem journal, the inode and directory entry remain", ["chall.img"]); assert got[0]["title"] == "Lost disk" and got[0]["commands"][0]["text"] == "sometool -x chall.img"
    assert mine.find("rsa modulus factors") == []; mine.index["at"] = 0


# ---------- the table itself ----------
@pytest.fixture(scope="module")
def table(tmp_path_factory):
    d = tmp_path_factory.mktemp("home"); fake = d / "fake.py"; notes = d / "obs"; notes.mkdir()
    fake.write_text("import json,sys,time\ntime.sleep(.4)\nq=sys.argv[1]\nn='Next' if \"They're on this path\" in q else 'First'\nprint(json.dumps({'paths':[{'name':f'{n} {w}','idea':i,'facts':['words'],'check':'look','move':''} for w,i in (('apple tree','green fruit hangs down'),('stone bridge','heavy grey blocks carry carts'),('river mouth','water reaches salty waves'),('cloud map','weather moves eastwards tonight'))]}))")
    env = {**os.environ, "GAMBIT_HOME": str(d / "g"), "GAMBIT_NOTES": str(notes), "GAMBIT_AGENT": f"{sys.executable} {fake} {{prompt}}", "GHIDRA_HOME": "/nowhere", "HOME": str(d)}
    p = subprocess.Popen([sys.executable, "-u", str(HERE.parent / "gambit.py"), "serve", "8377"], env=env, stdout=subprocess.PIPE, text=True); key = p.stdout.readline().rsplit("/", 2)[-2]; yield Table(key, d, notes); p.kill()


class Table:
    def __init__(self, key, home, notes): self.key, self.home, self.notes = key, home, notes
    def ask(self, how, path, body=None, head={}, key=None): c = http.client.HTTPConnection("127.0.0.1", 8377, timeout=8); c.request(how, f"/{key or self.key}/{path}", body, head); r = c.getresponse(); b = r.read(); return r.status, b
    def do(self, c, what, **d): return self.ask("POST", f"c/{c}/{what}", json.dumps(d))
    def board(self, c): return json.loads((self.home / "g/challenges" / c / "board.json").read_text())
    def new(self, title="T"): return json.loads(self.ask("POST", "new", json.dumps({"title": title}))[1])["id"]
    def until(self, c, ok, t=6):
        end = time.time() + t
        while time.time() < end:
            if ok(b := self.board(c)): return b
            time.sleep(.05)
        raise AssertionError(json.dumps(b)[:900])


def test_strangers_see_nothing(table):
    for how, path in (("GET", ""), ("GET", "live"), ("GET", "fonts/Barlow-Bold.ttf"), ("POST", "new")): assert table.ask(how, path, "{}" if how == "POST" else None, key="x" * len(table.key))[0] == 404
    for bad in ("fonts/../gambit.py", "fonts/..%2fgambit.py", "../token", "c/../../token/code"): assert table.ask("GET", bad)[0] == 404


def test_from_words_to_solved(table):
    c = table.new("Apple Vault"); table.do(c, "words", title="Apple Vault", gist="there is a usb keyboard recording in here", points=200); b = table.until(c, lambda b: b["paths"]); assert all(p["from"] == "book" for p in b["paths"])
    b = table.until(c, lambda b: any(p["from"] == "ai" for p in b["paths"]) and not b["busy"]); names = [p["name"] for p in b["paths"]]; assert len(names) == len(set(names)) <= 7; first = b["paths"][0]["id"]
    ai = [p for p in b["paths"] if p["from"] == "ai"]; table.do(c, "path", id=ai[0]["id"], state="dead"); table.do(c, "path", id=ai[1]["id"], state="on"); table.do(c, "path", id=ai[1]["id"], found="a key falls out")
    b = table.until(c, lambda b: any(p["parent"] == ai[1]["id"] for p in b["paths"]) and not b["busy"]); by = {p["id"]: p for p in b["paths"]}; assert by[ai[0]["id"]]["state"] == "dead" and by[ai[1]["id"]]["state"] == "on"
    table.do(c, "path", id=ai[1]["id"], state="works"); table.do(c, "path", id=ai[0]["id"], found="nothing there"); s, r = table.do(c, "solved", on=True); note = (table.notes / "gambit" / json.loads(r)["writeup"]).read_text()
    assert "# Apple Vault" in note and "200 points" in note and "a key falls out" in note and "flowchart LR" in note and f'["{ai[0]["name"]}"]:::dead' in note and f"- {ai[0]['name']}: nothing there" in note
    f = table.notes / "gambit/Apple Vault.md"; again = lambda: (table.do(c, "solved", on=False), table.do(c, "solved", on=True), len(list(f.parent.iterdir())))[-1]
    assert again() == 1; f.write_text(note + "my own words"); assert again() == 2 and "my own words" in f.read_text()      # what you wrote is never written over


def test_off_the_table_and_back_and_the_writeup_stays(table):
    c = table.new("Done One"); table.ask("POST", f"c/{c}/file", b"hello there", {"X-Name": "a.txt"}); table.do(c, "words", title="Done One", gist="there is a usb keyboard recording in here", points=5); w = json.loads(table.do(c, "solved", on=True)[1])["writeup"]; at = table.home / "g/challenges" / c; gone = table.home / "g/removed" / c
    assert table.do(c, "remove")[0] == 200 and not at.exists() and (gone / "files/a.txt").is_file() and (table.notes / "gambit" / w).is_file(); time.sleep(3); assert not at.exists() and table.do(c, "words", title="x")[0] == 404      # an AI that was still busy doesn't bring it back
    assert table.do(c, "back")[0] == 200 and (at / "files/a.txt").is_file() and not gone.exists(); assert table.until(c, lambda b: b["files"])["title"] == "Done One"; assert table.do(c, "back")[0] == 400 and table.do("nobody", "back")[0] == 404


def test_the_next_ai_takes_over_at_a_limit(monkeypatch):
    p = {"paths": [{"name": "Look here", "idea": "It's in the words.", "facts": ["words"], "check": "Look.", "move": ""}]}; asked, told = [], []; monkeypatch.setattr(agents, "resting", {}); monkeypatch.setattr(agents, "changed", lambda a, why: told.append(a))
    def stream(agent, prompt, limit=60):
        asked.append(agent)
        if agent.startswith("claude"): raise OSError("You've hit your limit · resets 3am")
        yield json.dumps(p)
    monkeypatch.setattr(agents, "stream", stream); who = ["claude sonnet", "claude opus", "agy x", "opencode y-free"]; by = list(brain.think("some words here", [], "", who))[-1][1]
    assert set(by) == {"agy x", "opencode y-free"} and sorted(told) == ["claude opus", "claude sonnet"]; asked.clear(); list(brain.think("some words here", [], "", who)); assert not [a for a in asked if a.startswith("claude")]      # not asked again right away
    agents.resting.update({a: 1 for a in agents.resting}); assert agents.ready(who) == who and not agents.failed("claude opus", "no usable answer")      # after the break Claude is first again


@pytest.mark.parametrize("event,ok", [({"name": "run_command", "args": {"CommandLine": "id"}}, 0), ({"name": "read_file", "args": {"Path": "/etc/passwd"}}, 0), ({"name": "read_file", "args": {"Path": "PIC"}}, 1), ({"name": "read_file", "args": {"Path": "PIC", "AbsolutePath": "/etc/passwd"}}, 0), ({"name": "write_file", "args": {"Path": "PIC"}}, 0), (None, 0)])
def test_agy_gets_no_tools(tmp_path, event, ok):
    pic = tmp_path / "page.png"; say = json.dumps({"toolCall": event}).replace("PIC", str(pic)) if event else "rubbish"
    for args, want in (([str(pic)], ok), ([], 0)): assert json.loads(subprocess.run([sys.executable, HERE.parent / "lock.py", *args], input=say, capture_output=True, text=True).stdout)["decision"] == ("allow" if want else "deny")


def test_your_filled_in_writeups_count_and_empty_drafts_do_not(tmp_path, monkeypatch):
    (tmp_path / "gambit").mkdir(); monkeypatch.setattr(mine, "VAULT", tmp_path); monkeypatch.setitem(mine.index, "at", 0); text = "# Sequel\n\n## Walkthrough\n\nThe mariadb server let root in without a password, so I listed every database and read the config table with the flag inside it on the first try.\n"
    f = tmp_path / "gambit/Sequel.md"; f.write_text(text); [(tmp_path / f"n{i}.md").write_text(f"# Note {i}\n\n" + " ".join(f"word{i}x{chr(97 + k)}" for k in range(26))) for i in range(30)]; ask = lambda: (mine.index.update(at=0), mine.find("mariadb server with root and no password, read the config table"))[1]
    assert not ask(); f.write_text(text + "\n```bash\nmysql -h target -u root\n```\n"); assert ask()[0]["title"] == "Sequel" and ask()[0]["commands"]


def test_a_file_stays_in_its_folder(table):
    c = table.new("Files"); s, _ = table.ask("POST", f"c/{c}/file", png(say=b"look closer"), {"X-Name": urllib.parse.quote("../../../evil.png")}); assert s == 200; b = table.until(c, lambda b: b["facts"]); assert b["files"][0]["name"] == "evil.png" and any(f["tag"] == "note" for f in b["facts"])
    f = table.home / "g/challenges" / c / "files/evil.png"; assert f.is_file() and not f.stat().st_mode & 0o111 and not (table.home / "evil.png").exists()


def test_everyone_sees_a_change_at_once(table):
    c = table.new("Live"); s = http.client.HTTPConnection("127.0.0.1", 8377, timeout=5); s.request("GET", f"/{table.key}/live"); r = s.getresponse(); assert json.loads(r.readline()[6:])["all"]; r.readline(); t = time.time(); threading.Timer(.1, lambda: table.do(c, "words", title="Seen", gist="", points=0)).start()
    while True:
        l = r.readline()
        if l.startswith(b"data") and json.loads(l[6:])["board"]["title"] == "Seen": break
    assert time.time() - t < .5


def test_bad_requests_do_no_harm(table):
    c = table.new("Bad"); assert table.do(c, "path", id="nope", state="dead")[0] == 400 and table.do(c, "nonsense")[0] == 400 and table.ask("POST", f"c/{c}/words", "{broken")[0] == 400 and table.do("nobody", "words")[0] == 404 and table.do(c, "words", title="ok", gist="x")[0] == 200


@pytest.mark.skipif(not ghidra.home(), reason="Ghidra isn't here")
def test_ghidra_finds_main_without_names(tmp_path):
    import shutil
    if not shutil.which("gcc"): pytest.skip("no compiler")
    (tmp_path / "a.c").write_text('#include <string.h>\n#include <stdio.h>\nint main(int c, char **v){ char b[32]; if(!fgets(b,32,stdin)) return 1; for(int i=0;b[i];i++) b[i]^=0x21; return memcmp(b,"SDBSDU",6); }'); subprocess.run(["gcc", "-O1", "-s", "-o", tmp_path / "a", tmp_path / "a.c"], check=True); got = ghidra.read(tmp_path / "a"); assert "0x21" in got[0]["code"] and "memcmp" in got[0]["code"] or "0x21" in " ".join(g["code"] for g in got)


def test_your_drawing_becomes_your_own_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("GAMBIT_HOME", str(tmp_path)); import importlib, gambit; G = importlib.reload(gambit); b = G.new("Old Stick", 0); b["files"] = [{"name": "usb.img", "size": 1}]; step = lambda t, s="open", a=-1: {"text": t, "state": s, "after": a}
    G.placed(b, {"steps": [step("usb.img", "start"), step("MOUNT IT", a=0), step("empty", "dead", 1), step("carve jpgs", "worked", 1), step("", a=3), step("strings", a=99)], "notes": ["pin 4444", "pin 4444"]})
    by = {p["name"]: p for p in b["paths"]}; assert set(by) == {"Mount it", "empty", "carve jpgs", "strings"} and by["Mount it"]["parent"] is None and by["empty"]["parent"] == by["carve jpgs"]["parent"] == by["Mount it"]["id"] and (by["empty"]["state"], by["carve jpgs"]["state"]) == ("dead", "works") and "pin 4444" in b["gist"]
    G.placed(b, {"steps": [step("Mount it"), step("empty", a=0)], "notes": []}); assert len(b["paths"]) == 4      # the same drawing twice changes nothing
    ai = [{"name": f"Way {i}", "idea": w, "check": "c", "facts": ["words"], "move": "", "learn": "", "score": 3 - i / 9, "by": ["x"], "from": "ai"} for i, w in enumerate(["apple tree green", "stone bridge heavy", "river mouth salty", "cloud map weather", "metal gate rusty", "paper boat fold", "wooden clock ticks"])]
    for _ in range(3): G.lay(b, ai, ["x"])
    assert {"Mount it", "strings"} <= {p["name"] for p in b["paths"]}
    with pytest.raises(ValueError): G.act(b, "drawing", {"png": "aGk=", "ink": []})
