"""Asks any AI agent that runs in a terminal, and only accepts an answer in the right shape."""
import base64, json, os, random, re, shlex, shutil, signal, subprocess, sys, tempfile, threading, time
from pathlib import Path

EYES = Path.home() / ".cache/gambit/eyes.json"      # which agents can really see a picture
GOOD = ("mimo", "deepseek", "muse", "hy4")          # free opencode models that read handwriting well in December 2026, tried first
slow = set()                                         # agents that got stuck in this run, they go last from then on
last = None                                          # the agent that gave the last answer
GEMINI = "gemini-4-hydrogen-medium"                  # the one agy uses here, if your account has it
LIMIT = re.compile(r"\b(limit|quota|429|rate.?limit|exhausted|out of (?:credits|usage)|insufficient)", re.I); BREAK = 20 * 60
resting = {}                                         # agents at their usage limit, and when to try them again
changed = lambda agent, why: None                    # gambit.py puts something here, to tell the open pages who took over


def failed(agent, why):
    """Remembers an agent that's at its limit, so the next question doesn't wait for it."""
    if not LIMIT.search(why or ""): return False
    new = resting.get(agent, 0) < time.time(); resting[agent] = time.time() + BREAK; new and changed(agent, why); return True
def ready(who): """The same agents, the ones at their limit last."""; t = time.time(); return sorted(who, key=lambda a: resting.get(a, 0) > t)
def nick(agent): return "Gemini" if agent.startswith("agy") else re.sub(r"^(claude |opencode (opencode/)?)|-free$", "", agent).capitalize()


ALONE = """---
description: Answers from the message alone
mode: primary
permissions:
  - action: "*"
    resource: "*"
    effect: deny
---

You answer one question from the message alone. You have no tools, no files and no internet. Think briefly, then answer at once in the form that's asked for.
"""      # opencode's own agents may run commands, and what they read here was written by strangers


def agents():
    """The ones to try, in order. GAMBIT_AGENT is a list with ; between them:
       claude | claude MODEL | agy (Gemini, through Antigravity) | agy MODEL | opencode (any free model) | opencode MODEL | any other command, with {prompt} and {image} where they go"""
    want = [a.strip() for a in os.environ.get("GAMBIT_AGENT", "").split(";") if a.strip()] or [a for a in ("claude sonnet", "claude opus", "agy", "opencode") if shutil.which(a.split()[0])]
    out = []
    for a in want:
        if a == "agy":
            try: a += " " + GEMINI if GEMINI in subprocess.run(["agy", "models"], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL).stdout.split() else ""
            except (OSError, subprocess.TimeoutExpired): pass
        if a != "opencode": out.append(a); continue
        try: free = [m.strip() for m in subprocess.run(["opencode", "models"], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL).stdout.split() if m.endswith("-free")]
        except (OSError, subprocess.TimeoutExpired): free = []
        out += ["opencode " + m for m in sorted(free, key=lambda m: next((i for i, g in enumerate(GOOD) if g in m), 9))]
    if not out: raise SystemExit("No AI agent found. Install opencode (it has free models), or set GAMBIT_AGENT to a command with {prompt} in it.")
    return out


def agy(d, model, prompt, pic=None):
    """The command for Antigravity. It has no switch for "no tools", so lock.py says no to each one, except for looking at the picture."""
    (Path(d) / ".agents").mkdir(); (Path(d) / ".agents/hooks.json").write_text(json.dumps({"gambit": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": shlex.join([sys.executable, str(Path(__file__).with_name("lock.py")), *([str(pic)] if pic else [])]), "timeout": 20}]}]}}))
    return ["agy", *(["--model", model] if model else []), "--no-server", "--sandbox", "--disable-slash-commands", "--output-format", "stream-json", "-p=" + (f"The picture is {pic}. Look at it first.\n\n" if pic else "") + prompt]


def forget(name, said):
    """agy and opencode save every message, pictures too. Nobody needs those again, so they're deleted right after the answer."""
    m = re.search(r'"conversation_id":\s*"([\w-]+)"' if name == "agy" else r'"sessionID":\s*"(ses_\w+)"', said) if name in ("agy", "opencode") else None
    cmd = m and (["agy", "conversations", "clean", "--yes", m[1]] if name == "agy" else ["opencode", "session", "delete", m[1]])
    def gone():
        subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        if name == "agy": shutil.rmtree(Path.home() / ".gemini/antigravity-cli/brain" / m[1], ignore_errors=True)      # agy forgets this one, and the pictures are in it
    if cmd: threading.Thread(target=gone).start()


def parts(said):
    """opencode's answer out of its events, which are the only place where it says how the session is called."""
    return "".join(e["part"]["text"] for l in said.splitlines() if l.startswith("{") and (e := json.loads(l)).get("type") == "text")


def call(cmd, folder, limit, text=None):
    """What a program prints. When the time is up everything it started goes too, or a stuck helper would keep us waiting."""
    with tempfile.TemporaryFile("w+") as out, tempfile.TemporaryFile("w+") as given:
        given.write(text or ""); given.seek(0); p = subprocess.Popen(cmd, stdin=given, stdout=out, stderr=subprocess.DEVNULL, cwd=folder, start_new_session=True)
        try: p.wait(limit)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL); p.wait(); raise
        finally: out.seek(0); forget(cmd[0], out.read(9000))
        out.seek(0); return out.read()


def run(agent, prompt, image=None, limit=150):
    """What the agent said. It works in an empty folder, and claude, agy and opencode get no tools."""
    name, _, model = agent.partition(" ")
    with tempfile.TemporaryDirectory() as d:
        pic = Path(d) / "page.png"
        if image: pic.write_bytes(image)
        if name == "claude" and "{prompt}" not in agent:
            content = ([{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": base64.b64encode(image).decode()}}] if image else []) + [{"type": "text", "text": prompt}]
            cmd = ["claude", "-p", "--model", model or "sonnet", "--tools", "", "--safe-mode", "--no-session-persistence", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"]
            said = call(cmd, d, limit, json.dumps({"type": "user", "message": {"role": "user", "content": content}}))
            r = next((r for r in map(json.loads, filter(None, said.splitlines())) if r.get("type") == "result"), {})
            if r.get("is_error"): raise OSError(str(r.get("result") or "error")[:200])
            return r.get("result") or ""
        if name == "agy" and "{prompt}" not in agent:
            r = next((r["result"] for r in map(json.loads, (l for l in call(agy(d, model, prompt, pic if image else None), d, limit).splitlines() if l.startswith("{"))) if r.get("event") == "result"), {})
            if r.get("status") != "SUCCESS": raise OSError(str(r.get("error") or r.get("status") or "no answer")[:200])
            return r.get("response") or ""
        if name == "opencode" and "{prompt}" not in agent: (Path(d) / ".opencode/agents").mkdir(parents=True); (Path(d) / ".opencode/agents/alone.md").write_text(ALONE); cmd = ["opencode", "run", "-m", model, "--agent", "alone", "--format", "json", prompt, *(["-f", str(pic)] if image else [])]; return parts(call(cmd, d, limit))
        elif "{prompt}" not in agent or image and "{image}" not in agent: return ""
        else: cmd = [w.replace("{prompt}", prompt).replace("{image}", str(pic) if image else "") for w in shlex.split(agent)]
        return call(cmd, d, limit)


def stream(agent, prompt, limit=60):
    """The same as run(), but gives the answer piece by piece while it's being written. Claude thinks only a little here, because someone is waiting."""
    name, _, model = agent.partition(" ")
    if "{prompt}" in agent or name not in ("claude", "agy", "opencode"): yield run(agent, prompt, None, limit); return
    with tempfile.TemporaryDirectory() as d:
        if name == "claude": model, _, effort = model.partition(" "); cmd = ["claude", "-p", "--model", model or "sonnet", "--effort", effort or "low", "--tools", "", "--safe-mode", "--no-session-persistence", "--input-format", "stream-json", "--output-format", "stream-json", "--include-partial-messages", "--verbose"]; given = json.dumps({"type": "user", "message": {"role": "user", "content": prompt}})
        elif name == "agy": cmd = agy(d, model, prompt); given = ""
        else: (Path(d) / ".opencode/agents").mkdir(parents=True); (Path(d) / ".opencode/agents/alone.md").write_text(ALONE); cmd = ["opencode", "run", "-m", model, "--agent", "alone", "--format", "json", prompt]; given = ""
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=d, start_new_session=True, text=True); end = threading.Timer(limit, lambda: p.poll() is None and os.killpg(p.pid, signal.SIGKILL)); end.start()
        first = ""
        try:
            if given: p.stdin.write(given)
            p.stdin.close()
            for line in p.stdout:
                first = first or line if "conversation_id" in line or "sessionID" in line else first
                try: e = json.loads(line)
                except ValueError: continue
                if e.get("type") == "error": raise OSError(str(e.get("error", {}).get("message", "error"))[:120])
                if e.get("type") == "result" and e.get("is_error"): raise OSError(str(e.get("result") or "error")[:200])
                if e.get("event") == "result" and e["result"].get("status") != "SUCCESS": raise OSError(str(e["result"].get("error") or e["result"].get("status"))[:200])
                if e.get("type") == "stream_event" and (x := e["event"].get("delta", {}).get("text")): yield x
                elif e.get("type") == "text": yield e["part"]["text"]
                elif e.get("event") == "step_update" and e["step_update"].get("step_type") == "agent_response" and (x := e["step_update"].get("text_delta")): yield x
        finally:
            end.cancel()
            if p.poll() is None: os.killpg(p.pid, signal.SIGKILL)
            p.wait(); p.stdout.close(); forget(name, first)


def sees(agent):
    """Some models say they read a picture and make it up, so each one gets an eye test first: a random word."""
    known = json.loads(EYES.read_text()) if EYES.is_file() else {}
    if agent not in known:
        word = "".join(random.choices("ACDEFHJKLMNPRTUVWXY", k=6)); pic = subprocess.run(["magick", "-size", "420x130", "-gravity", "center", "-background", "white", "-fill", "black", f"label:{word}", "png:-"], capture_output=True, check=True).stdout
        try: got = run(agent, "Which word is in the attached picture? Answer with the word only.", pic, 60)
        except subprocess.TimeoutExpired: return False
        except OSError as e: failed(agent, str(e)); return False
        known = json.loads(EYES.read_text()) if EYES.is_file() else {}; known[agent] = word in got.upper().replace(" ", ""); EYES.parent.mkdir(parents=True, exist_ok=True); EYES.write_text(json.dumps(known, indent=1))
    return known[agent]


def wrong(v, shape, at="answer"):
    """What doesn't fit the shape, or None. The small part of JSON Schema that's used here."""
    kinds = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool}; want = kinds[shape["type"]]
    if not isinstance(v, want) or want is int and isinstance(v, bool): return f"{at} should be a JSON {shape['type']}"
    if "enum" in shape and v not in shape["enum"]: return f"{at} should be one of {shape['enum']}"
    if want is dict: return next((e for k, s in shape["properties"].items() if (e := f"{at}.{k} is missing" if k not in v else wrong(v[k], s, f"{at}.{k}"))), None)
    if want is list: return next((e for i, x in enumerate(v) if (e := wrong(x, shape["items"], f"{at}[{i}]"))), None)


def parse(text):
    """The JSON object in an answer, also when the agent talks around it."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", text); read = json.JSONDecoder(strict=False); found = []
    for m in re.finditer(r"\{", text):
        if found and m.start() < found[-1][1]: continue
        try: v, end = read.raw_decode(text, m.start()); found.append((v, end))
        except json.JSONDecodeError: pass
    return max((v for v, _ in found), key=lambda v: len(json.dumps(v)), default=None)


def sample(s): return {k: sample(v) for k, v in s["properties"].items()} if s["type"] == "object" else [sample(s["items"])] if s["type"] == "array" else s.get("enum", ["..."])[0] if s["type"] == "string" else 1 if s["type"] == "integer" else True


def ask(prompt, shape, image=None, not_by=None):
    """An answer in this shape from the first agent that manages it. not_by: an agent that shouldn't check its own work, if there's another."""
    global last
    all_ = sorted(ready(agents()), key=lambda a: (resting.get(a, 0) > time.time(), a in slow, a == not_by)); why = "no agent can see pictures" if image else ""
    for agent in all_:
        if image and not sees(agent): continue
        extra = ""
        for _ in range(2):
            try: text = run(agent, prompt + "\n\nReply with one JSON object and nothing else, in exactly this shape (lists can be empty or longer):\n" + json.dumps(sample(shape)) + extra, image, 60 if image else 150)
            except (subprocess.TimeoutExpired, OSError) as e: why = f"{agent}: {e if isinstance(e, OSError) else type(e).__name__}"; failed(agent, str(e) if isinstance(e, OSError) else "") or slow.add(agent); break
            got = parse(text); bad = wrong(got, shape) if got is not None else "that wasn't JSON"
            if not bad: last = agent; return got
            why = f"{agent}: {bad}"; extra = f"\n\nYour last answer didn't fit: {bad}. Send the whole object again."
    raise RuntimeError(f"no agent gave a usable answer ({why})")
