"""The readable C of a program, made by Ghidra in the background. The program is only read, never run. Without Ghidra this simply gives nothing."""
import base64, glob, os, re, shutil, signal, subprocess, tempfile, threading
from pathlib import Path
ONE = threading.Semaphore(2)      # Ghidra is heavy, so two at a time at most


def home():
    for g in [os.environ.get("GHIDRA_HOME", ""), *sorted(glob.glob(str(Path.home() / ".local/opt/ghidra_*_PUBLIC")), reverse=True), *glob.glob("/opt/ghidra*"), *glob.glob(str(Path.home() / "ghidra*"))]:
        if g and os.access(Path(g) / "support/analyzeHeadless", os.X_OK): return Path(g)


def java():
    if os.environ.get("JAVA_HOME"): return os.environ["JAVA_HOME"]
    return next((j for j in sorted(glob.glob(str(Path.home() / ".local/opt/jdk-*")), reverse=True) if os.access(Path(j) / "bin/javac", os.X_OK)), "")


def read(path, limit=150):
    """[{name, compares, code}], the main routine first."""
    g = home()
    if not g: return []
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
    if j := java(): env |= {"JAVA_HOME": j, "PATH": f"{j}/bin:{env.get('PATH', '')}"}
    with ONE, tempfile.TemporaryDirectory(prefix="gambit-") as d:
        shutil.copyfile(path, Path(d) / "program")
        p = subprocess.Popen([str(g / "support/analyzeHeadless"), d, "p", "-import", str(Path(d) / "program"), "-scriptPath", str(Path(__file__).parent), "-postScript", "Readable.java", "-analysisTimeoutPerFile", str(limit - 30), "-deleteProject"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, cwd=d, start_new_session=True)
        try: out = p.communicate(timeout=limit)[0].decode(errors="replace")
        except subprocess.TimeoutExpired: os.killpg(p.pid, signal.SIGKILL); p.wait(); return []
    rows = []
    for m in re.findall(r"@@([A-Za-z0-9+/=]+)@@", out): name, compares, c = base64.b64decode(m).decode(errors="replace").split("\n", 2); rows.append({"name": name, "compares": bool(compares), "code": re.sub(r"\n{2,}", "\n", re.sub(r"/\* WARNING:.*?\*/\n?", "", c))})
    return rows


def text(path, rows=None, most=5000):
    """The same for the AI, as one piece."""
    rows = read(path) if rows is None else rows; return f"--- {Path(path).name}, decompiled ---\n" + "\n\n".join(f["code"] for f in rows)[:most] if rows else ""


if __name__ == "__main__":
    import sys, time
    t = time.time(); r = read(sys.argv[1]); print(f"{time.time() - t:.1f} s, {len(r)} functions"); print("\n\n".join(("// compares something\n" if f["compares"] else "") + f["code"] for f in r)[:int((sys.argv + ["", "2500"])[2] or 2500)])
