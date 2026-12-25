"""Looks at a challenge's files and says what's true about them. Nothing in a file is ever run, only its bytes are read.

    python3 facts.py FILE...        prints the facts and how long it took"""
import base64, bisect, collections, concurrent.futures as cf, io, json, math, os, re, shutil, struct, subprocess, sys, tarfile, time, zipfile, zlib
from pathlib import Path

MOST = 64 << 20                                     # how much of a big file is read
BOX = {"PATH": "/usr/sbin:/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C.UTF-8"}
POOL = cf.ThreadPoolExecutor(12)


try: import numpy as np
except ImportError: np = None      # then the pictures and sounds are only looked at from the outside


def tool(*cmd, limit=6, text=True):
    """What one of the usual programs says about a file, or nothing if it's missing or slow."""
    if not shutil.which(cmd[0], path=BOX["PATH"]): return "" if text else b""
    try: out = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=limit, env=BOX).stdout
    except (subprocess.TimeoutExpired, OSError): return "" if text else b""
    return out.decode(errors="replace") if text else out


def entropy(b):
    if not b: return 0.0
    n = len(b); return -sum(c / n * math.log2(c / n) for c in collections.Counter(b).values())


def size(n): return f"{n} bytes" if n < 1024 else f"{n / 1024:.1f} KB" if n < 1 << 20 else f"{n / (1 << 20):.1f} MB"
def short(t, n=90): t = " ".join(str(t).split()); return t if len(t) <= n else t[:n - 1] + "…"


# ---------- what kind of file it is ----------
MAGIC = [(b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg"), (b"GIF8", "gif"), (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"%PDF-", "pdf"), (b"\x7fELF", "elf"), (b"MZ", "exe"), (b"\xd4\xc3\xb2\xa1", "pcap"), (b"\xa1\xb2\xc3\xd4", "pcap"), (b"\x4d\x3c\xb2\xa1", "pcap"), (b"\x0a\x0d\x0d\x0a", "pcap"), (b"SQLite format 3\0", "sqlite"), (b"Rar!\x1a\x07", "rar"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\x1f\x8b", "gz"), (b"BZh", "bz2"), (b"\xfd7zXZ\0", "xz"), (b"BM", "bmp"), (b"ID3", "mp3"), (b"\xff\xfb", "mp3"), (b"fLaC", "flac"), (b"OggS", "ogg"), (b"MThd", "midi"), (b"\xd0\xcf\x11\xe0", "ole"), (b"ElfFile\0", "evtx"), (b"\xca\xfe\xba\xbe", "class"), (b"regf", "registry"), (b"\0asm", "wasm"), (b"LUKS\xba\xbe", "luks"), (b"hsqs", "squashfs"), (b"PMDM", "dmp"), (b"MDMP", "dmp"), (b"PAGEDU", "dmp"), (b"KDMV", "vmdk"), (b"QFI\xfb", "qcow2"), (b"-----BEGIN ", "pem"), (b"II*\0", "tiff"), (b"MM\0*", "tiff")]
def kind(b, name=""):
    for m, k in MAGIC:
        if b.startswith(m) and not (k == 'exe' and b[int.from_bytes(b[60:64], 'little'):][:2] not in (b'PE', b'NE', b'LE')): return ("jar" if name.lower().endswith((".jar", ".apk")) else k) if k in ("zip",) else k
    if b[:4] == b"RIFF": return {b"WAVE": "wav", b"WEBP": "webp", b"AVI ": "avi"}.get(b[8:12], "riff")
    if b[4:8] == b"ftyp": return "mp4"
    if b[257:262] == b"ustar": return "tar"
    if len(b) > 1100 and b[1080:1082] == b"\x53\xef" or b[510:512] == b"\x55\xaa" or b[32769:32774] == b"CD001": return "disk"
    if re.match(rb"[\x00-\xff]\x0d\x0d\x0a", b) and name.endswith(".pyc") or name.endswith(".pyc"): return "pyc"
    head = b[:20000]
    if head and sum(c < 9 or 13 < c < 32 and c != 27 for c in head) / len(head) < .01 and entropy(head) < 6.6: return "text"
    return "data"


# ---------- the facts. Each is (tag, what it says, how much it stands out from 0 to 3) ----------
FLAG = re.compile(rb"[A-Za-z][A-Za-z0-9_]{1,15}\{[ -z|~]{4,90}\}")
def runs(b, n=6): return [m.group().decode() for m in re.finditer(rb"[\x20-\x7e\t]{%d,}" % n, b[:MOST])] + [m.group().decode("utf-16le") for m in re.finditer(rb"(?:[\x20-\x7e]\0){%d,}" % n, b[:MOST >> 2])]


def morse(t):
    """Morse words standing in the middle of normal text, like ... .- - ..- .-. -."""
    return [m for l in t.splitlines() for m in re.findall(r"(?<!\S)(?:[.\-·–—_]{1,6}[ /]+){3,}[.\-·–—_]{1,6}(?!\S)", l) if re.search(r"[.·]", m) and re.search(r"[\-–—_]", m)]


def codes(text):
    """Which writing a piece of text could be: hex, base64, Morse and so on."""
    t = "".join(text.split()); out = []
    if len(t) < 8: return out
    if re.fullmatch(r"\d{30,}", t) and not set(t) <= {"0", "1"}: return [("big-number", f"is one number of {len(t)} digits")]
    if re.fullmatch(r"(?:0x)?[0-9a-fA-F]{16,}", t) and len(t) % 2 == 0 and not set(t) <= {"0", "1"}: out.append(("hex", "is all hex digits"))
    elif re.fullmatch(r"(?:(?:\\x|0x)[0-9a-fA-F]{2},?)+", t): out.append(("hex", "is bytes written as \\x.. or 0x.."))
    elif re.fullmatch(r"[01]{16,}", t): out.append(("binary", f"is only 0 and 1, {len(t)} of them" + (", which is whole bytes" if len(t) % 8 == 0 else ", in groups of 7" if len(t) % 7 == 0 else "")))
    elif re.fullmatch(r"[.\-_/|·–—]{12,}", t): out.append(("morse", "is only dots, dashes and breaks"))
    elif re.fullmatch(r"[ACGTU]{12,}", t): out.append(("dna", "uses only the letters A, C, G and T"))
    elif re.fullmatch(r"[+\-<>.,\[\]]{20,}", t): out.append(("esolang", "is Brainfuck code"))
    elif re.fullmatch(r"(?:Ook[.!?])+", t): out.append(("esolang", "is Ook! code"))
    elif re.fullmatch(r"[\[\]()!+]{30,}", t): out.append(("esolang", "is JavaScript written with six signs"))
    elif re.fullmatch(r"[A-Z2-7]{16,}=*", t) and re.search(r"[2-7]", t) and len(t) % 8 == 0: out.append(("base32", "looks like base32"))
    elif re.fullmatch(r"[A-Za-z0-9+/_-]{20,}={0,2}", t) and re.search(r"[a-z]", t) and re.search(r"[A-Z]", t) and re.search(r"\d|=", t):
        raw = b""
        try: raw = base64.b64decode(t + "=" * (-len(t) % 4), altchars=b"-_" if re.search("[-_]", t) else None)
        except ValueError: pass
        good = raw and sum(32 <= c < 127 or c in (9, 10, 13) for c in raw) / len(raw); out.append(("base64", "looks like base64" + (", and it opens into readable text" if good and good > .95 else f", and it opens into a {kind(raw)} file" if raw and kind(raw) not in ("data", "text") else ", but what comes out isn't readable" if raw else "")))
    elif re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{24,}", t) and re.search(r"[a-z]", t) and re.search(r"[A-Z]", t) and re.search(r"\d", t): out.append(("base58", "could be base58"))
    elif re.fullmatch(r"[!-u]{24,}|<~.+~>", t) and len(set(t)) > 25 and not re.search(r"[a-z]{6}", t): out.append(("base85", "could be base85"))
    nums = re.findall(r"\d+", text)
    if not out and len(nums) >= 8 and re.fullmatch(r"[\d\s,;:\[\]().-]+", text.strip()):
        v = [int(x) for x in nums if len(x) < 6]; out.append(("numbers", f"is a list of {len(nums)} numbers" + (", all of them printable characters" if v and all(32 <= x < 127 for x in v) else ", all from 1 to 26" if v and all(1 <= x <= 26 for x in v) else ", all below 256" if v and all(x < 256 for x in v) else ", all in base 8" if v and all(set(str(x)) <= set("01234567") for x in v) else "")))
    return out


ENGLISH = dict(zip("abcdefghijklmnopqrstuvwxyz", (8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2, 6.1, 7, .15, .77, 4, 2.4, 6.7, 7.5, 1.9, .1, 6, 6.3, 9.1, 2.8, .98, 2.4, .15, 2, .07)))
COMMON = re.compile(r"\b(?:the|and|you|that|this|with|for|are|have|not|was|from|your|but|all|can)\b", re.I)
def cipher(text):
    """What the letters give away about a classic cipher."""
    t = re.sub(r"[^a-z]", "", text.lower()); words = len(re.findall(r"[A-Za-z]{2,}", text))
    if len(t) < 40 or words and len(COMMON.findall(text)) / words > .06 or re.search(r"\b(?:def|import|function|return|class|var|const)\b", text): return []
    c = collections.Counter(t); n = len(t); same = sum(v * (v - 1) for v in c.values()) / (n * (n - 1)); fit = lambda k: sum((c[chr((i + k) % 26 + 97)] / n * 100 - ENGLISH[chr(i + 97)]) ** 2 / ENGLISH[chr(i + 97)] for i in range(26)); k = min(range(26), key=fit); out = []
    if fit(k) < 60 and k: return [("caesar", f"reads like English if every letter moves back by {k}", 3)]
    if fit(0) < 45 and same > .058: return [("transposition", "has the letter counts of normal English, but the words make no sense: the letters may only be in another order", 3)]
    if same > .058: out.append(("substitution", f"has uneven letter counts like a real language (repeat rate {same:.3f}), so one letter may always stand for the same other letter", 2))
    elif n > 80:
        by = {p: sum((lambda g: sum(v * (v - 1) for v in collections.Counter(g).values()) / max(1, len(g) * (len(g) - 1)))(t[i::p]) for i in range(p)) / p for p in range(2, min(21, n // 14))}; top = max(by, key=by.get, default=0)
        if top and by[top] > .056: p = next((d for d in range(2, top) if top % d == 0 and by.get(d, 0) > by[top] - .008), top); out.append(("vigenere", f"has flat letter counts, but they turn uneven again when you take every {p}th letter: a repeating key of length {p}", 3))
        else: out.append(("flat", f"has flat letter counts (repeat rate {same:.3f}), so it isn't a simple letter swap", 1))
    return out


def text(b, name):
    t = b[:600_000].decode("utf-8", "replace"); lines = t.splitlines(); out = []; code = re.search(r"\.(py|sage|js|c|cpp|java|go|rs|php|rb|sh|sol|pl|cs|ts|asm|s)$", name, re.I) or re.search(r"^\s*(?:import |from \w+ import|def |#include|function |<\?php)", t, re.M)
    zero = collections.Counter(c for c in t if c in "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u2062\u2063\u2064")
    if sum(zero.values()) > 4: out.append(("invisible", f"has {sum(zero.values())} invisible characters of {len(zero)} kinds in it", 3))
    tail = [re.search(r"[ \t]*$", l).group() for l in lines]; odd = sum(bool(x) for x in tail)
    if odd >= 4 and odd > len(lines) * .2 or t and sum(c in " \t\r\n" for c in t) / len(t) > .9 and len(t) > 60: out.append(("whitespace", f"has spaces and tabs at the end of {odd} of its {len(lines)} lines", 3))
    look = [c for c in t if "\u0400" <= c <= "\u04ff" or "\uff00" <= c <= "\uff5e" or "\U0001d400" <= c <= "\U0001d7ff"]; latin = sum(c.isascii() and c.isalpha() for c in t)
    if 0 < len(look) < latin * .3: out.append(("lookalikes", f"has {len(look)} letters that only look like normal ones", 3))
    if code: return out + source(t, name)
    whole = codes(t)
    if whole: out += [(k, f"{x}", 3) for k, x in whole]
    else:
        out += cipher(t) if t.lstrip()[:1] not in '{[<' and len(re.findall(r'[0-9]', t)) < len(t) * .12 else []
        for l in sorted({w for l in lines for w in re.findall(r"[^\s\"'<>=:,;]{20,}={0,2}|(?:[.\-/]{1,7} ){6,}[.\-/]+", l) if not re.match(r"https?://|[\w./-]+\.\w{2,4}$", w)}, key=len, reverse=True)[:40]:
            for k, x in codes(l)[:1]:
                if k != "big-number" and not (k == "morse" and len(set(l)) < 2): out.append((k, f"has a piece that {x}: {short(l, 44)}", 2))
        if (m := morse(t)) and not any(o[0] == "morse" for o in out): out.append(("morse", f"has {len(m)} piece{'s' * (len(m) > 1)} of Morse in the middle of its text: {short(m[0], 44)}", 3))
        if len(lines) > 3 and all(re.fullmatch(r"\s*-?\d+(?:\.\d+)?(?:[\s,;]+-?\d+(?:\.\d+)?){1,3}\s*", l) for l in lines[1:200] if l.strip()): out.append(("points", f"is {len(lines)} rows of {len(re.findall(r'-?[0-9.]+', lines[1]))} numbers, which could be points, pixels or readings", 2))
    out += numbers(t)
    if not out: out.append(("text", f"is text, {len(lines)} lines: {short(t, 80)}", 1))
    if re.search(r"^(?:From|Received|Subject|MIME-Version): ", t, re.M | re.I): out.append(("email", f"is an email with {len(re.findall(r'^Received:', t, re.M))} Received lines" + (f" and {len(re.findall('attachment', t))} attachments" if "attachment" in t else ""), 2))
    if re.search(r'"(?:GET|POST|HEAD) /\S* HTTP|\d+\.\d+\.\d+\.\d+ - - \[', t): out.append(("weblog", f"is a web server log with {len(lines)} lines", 2))
    elif len(lines) > 30 and sum(bool(re.search(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d|\w{3} +\d+ \d\d:\d\d:\d\d|^\[?\d\d:\d\d:\d\d", l)) for l in lines[:200]) > min(200, len(lines)) * .6: out.append(("log", f"is a log with {len(lines)} lines", 2))
    if t.lstrip()[:1] in "{[":
        try: v = json.loads(t); out.append(("json", f"is JSON, {'a list of ' + str(len(v)) + ' things' if isinstance(v, list) else 'with ' + short(', '.join(v), 70)}", 1))
        except (json.JSONDecodeError, RecursionError): pass
    if re.search(r"<(?:html|svg|script|!doctype)", t[:3000], re.I): out.append(("html", "is a web page" + (f" with {t.count('<!--')} comments" if "<!--" in t else ""), 1))
    if re.search(r"^\$(?:1|2[aby]|5|6|y|argon2\w+)\$|\b[a-f0-9]{32}\b(?![a-f0-9])|:\$\w+\$", t, re.M) and len(t) < 20000: out.append(("hash", "has something that looks like a password hash", 2))
    return out


def numbers(t):
    """Big numbers with names on them: RSA, Diffie-Hellman, curves."""
    v = {}
    for m in re.finditer(r"(?<![\w.])([A-Za-z_][\w']{0,14}?)\s*[:=]\s*[\[(]?\s*(0x[0-9a-fA-F]+|\d+)", t): v.setdefault(m[1].lower(), []).append(int(m[2], 16 if m[2][:2] == '0x' else 10) if len(m[2]) < 4200 else 0)
    n = [x for k in v if re.fullmatch(r"n\d*|modulus|n_\w+", k) for x in v[k] if x.bit_length() > 60]; e = [x for k in v if re.fullmatch(r"e\d*|exponent", k) for x in v[k]]; c = [x for k in v if re.fullmatch(r"c\d*|ct\d*|cipher\w*|enc\w*|flag_enc", k) for x in v[k] if x.bit_length() > 40]; out = []
    if n:
        big = max(x.bit_length() for x in n); out.append(("rsa", f"has an RSA public key: n has {big} bits" + (f", e is {e[0]}" if e and e[0] < 1 << 40 else f", e has {e[0].bit_length()} bits" if e else ""), 3))
        if big < 400: out.append(("rsa-small-n", f"n is only {big} bits long, short enough to take apart", 3))
        if len(set(n)) > 1:
            out.append(("rsa-many-n", f"there are {len(set(n))} different n", 2)); u = list(dict.fromkeys(n))[:200]
            if any(math.gcd(a, b) > 1 for i, a in enumerate(u) for b in u[i + 1:i + 60]): out.append(("rsa-shared", "two of the n share a prime factor", 3))
        elif len(n) > 1 or len(set(e)) > 1 and len(c) > 1: out.append(("rsa-same-n", f"the same n is used with {len(set(e)) or 1} different e", 3))
        if e and e[0] <= 17: out.append(("rsa-small-e", f"e is only {e[0]}", 3))
        if e and e[0].bit_length() > big * .6: out.append(("rsa-big-e", "e is about as big as n, which usually means d is small", 3))
        r = math.isqrt(n[0]); r += r * r < n[0]
        for i in range(3000):
            y = r * r - n[0]; s = math.isqrt(y)
            if s * s == y: out.append(("rsa-close", "the two primes of n are very close to each other", 3)); break
            r += 1
        extra = [k for k in v if k in ("p", "q", "d", "dp", "dq", "phi", "hint", "leak", "p_high", "phigh", "pbar", "s", "x") and max(v[k]).bit_length() > 40]
        if extra: out.append(("rsa-leak", f"it also gives away {', '.join(extra)}", 3))
        if c and e and e[0] < 20:
            root = round(c[0] ** (1 / e[0])) if c[0].bit_length() < 900 else 0
            if c[0].bit_length() < big - 40 or root and root ** e[0] == c[0]: out.append(("rsa-no-wrap", f"the encrypted number is much smaller than n ({c[0].bit_length()} bits)", 3))
    elif "g" in v and "p" in v and max(v["p"]).bit_length() > 16: out.append(("dh", f"has a prime p of {max(v['p']).bit_length()} bits and a generator g, like Diffie-Hellman or ElGamal", 3))
    if {"a", "b", "p"} <= set(v) and max(v["p"]).bit_length() > 16: out.append(("ecc", f"has the numbers of an elliptic curve: a, b and a prime of {max(v['p']).bit_length()} bits", 3))
    if "r" in v and "s" in v and len(set(v["r"])) < len(v["r"]) or {"r1", "r2"} <= set(v) and v["r1"] == v["r2"]: out.append(("nonce-reuse", "two signatures have the same r", 3))
    return out


SIGNS = [("aes-ecb", r"MODE_ECB|modes\.ECB|aes-\d+-ecb", "uses AES in ECB mode", 3), ("aes-cbc", r"MODE_CBC|modes\.CBC|aes-\d+-cbc", "uses AES in CBC mode", 2), ("aes-ctr", r"MODE_CTR|modes\.CTR", "uses AES in CTR mode", 2), ("aes-gcm", r"MODE_GCM|AESGCM", "uses AES in GCM mode", 2), ("des", r"\bDES3?\b", "uses DES", 2), ("padding", r"unpad\(|Padding(?:Error)?|incorrect padding", "takes padding off after decrypting", 1), ("weak-random", r"random\.seed|srand\s*\(|\btime\.time\(\)|Math\.random|new Random\(|mt19937|getrandbits", "makes its random numbers in a way that can be predicted", 2), ("lcg", r"\*\s*(?:self\.)?\w+\s*\+\s*(?:self\.)?\w+\s*\)?\s*%\s*\w+", "makes each number from the one before with multiply, add and remainder", 2), ("lfsr", r"lfsr|taps?\b|>>\s*1.*\^|\^.*>>\s*1", "has a shift register that feeds itself with xor", 2), ("xor", r"(?<!\*)\^(?!=)|\bxor\b", "mixes bytes with xor", 2), ("rsa-code", r"getPrime|RSA\.|inverse\(|bytes_to_long|nextprime|next_prime", "does RSA itself", 2), ("rsa-close", r"next_?prime\(\s*p", "takes the second prime right after the first", 3), ("ecc", r"EllipticCurve|\bEC\(|secp\w+|ecdsa|Point\(", "works with an elliptic curve", 2), ("lattice", r"\bLLL\b|matrix\(ZZ|lwe\b|knapsack", "works with a lattice or a knapsack", 2), ("hash-length", r"(?:md5|sha1|sha256|sha512)\(\s*\w*(?:secret|key|salt)\w*\s*\+", "signs things by hashing a secret with the message after it", 3), ("hash", r"hashlib|md5\(|sha1\(|sha256\(|CryptoJS", "uses hashes", 1), ("jail", r"\beval\(|\bexec\(|__builtins__|ast\.parse", "runs text you give it as code", 2), ("pickle", r"pickle\.loads?|yaml\.load\(|unserialize\(|ObjectInputStream", "opens data that can carry code", 3), ("sqli", r"(?:SELECT|INSERT|UPDATE)[^;\n]*(?:%s|\+\s*\w+|\{\w+\}|\$\w+)", "puts your words straight into a database question", 3), ("template", r"render_template_string|Template\(", "builds a page template out of text", 2), ("shell", r"os\.system|subprocess\.\w+\([^)]*shell\s*=\s*True|\bsystem\(|popen\(|shell_exec", "passes text to a shell", 2), ("overflow", r"\bgets\s*\(|strcpy\s*\(|strcat\s*\(|scanf\s*\(\s*\"%s|read\s*\(\s*0", "copies input without looking at its length", 3), ("format-string", r"printf\s*\(\s*[a-z_]\w*\s*\)", "prints your text as a format string", 3), ("free", r"\bfree\s*\(", "frees memory by hand", 1), ("compare", r"strcmp|strncmp|memcmp|==\s*(?:flag|password|secret)", "compares your input with something", 1), ("vm", r"opcode|bytecode|\bpc\s*\+=|case\s+0x\w+:", "has its own little machine with opcodes", 2), ("contract", r"pragma solidity|msg\.sender", "is a smart contract", 3), ("reentrancy", r"\.call\{\s*value", "sends money before it's done with the bookkeeping", 2), ("jwt", r"jwt\.|JSON Web Token|HS256|RS256", "uses signed login tokens (JWT)", 2), ("permute", r"shuffle\(|permut|sbox|s_box", "shuffles or swaps values with a table", 2), ("z3", r"(?:if|assert|and)\s.*(?:flag|inp|key|s)\[\d+\].*(?:[-+*^].*)?==", "checks the characters of your input one rule at a time", 3), ("obfuscated", r"_0x[0-9a-f]{4,}|exec\(.*(?:decode|decompress)|chr\(\d+\)\s*\+\s*chr\(", "is made hard to read on purpose", 2)]
def source(t, name): return [("source", f"is source code, {len(t.splitlines())} lines", 1)] + [(k, f"the code {x}", w) for k, r, x, w in SIGNS if re.search(r, t)] + numbers(t)


def der(b, at=0, deep=0):
    """All the whole numbers in a DER file, in order."""
    out = []
    while at + 2 <= len(b) and deep < 6:
        tag, n = b[at], b[at + 1]; at += 2
        if n & 128: k = n & 127; n = int.from_bytes(b[at:at + k]); at += k
        body = b[at:at + n]; at += n
        if tag == 2: out.append(int.from_bytes(body))
        elif tag in (0x30, 0x31) or tag == 3 and body[1:2] == b"\x30" or tag == 4 and body[:1] == b"\x30": out += der(body[1:] if tag == 3 else body, 0, deep + 1)
    return out


def pem(b):
    t = b.decode("latin1"); out = []; keys = []; parts = re.findall(r"-----BEGIN ([A-Z0-9 ]+)-----(.+?)-----END", t, re.S); names = collections.Counter(k for k, _ in parts); out.append(("pem", "has " + ", ".join(f"{n} {k.lower()}{'s' * (n > 1)}" for k, n in names.items()), 2))
    for k, body in parts:
        if "PRIVATE" in k and ("ENCRYPTED" in body or "ENCRYPTED" in k): out.append(("locked-key", "has a private key with a password on it", 3)); continue
        try: v = der(base64.b64decode(re.sub(r"[^A-Za-z0-9+/=]", "", body)))
        except ValueError: continue
        v = [x for x in v if x > 2]
        if "PUBLIC" in k and len(v) >= 2 or "CERT" in k and len(v) >= 2:
            n = max(v); e = v[v.index(n) + 1] if v.index(n) + 1 < len(v) else 65537; keys.append((n, e))
    rest = re.sub(r"-----BEGIN .+?-----END [A-Z0-9 ]+-----", "", t, flags=re.S)
    return out + numbers("\n".join(f"n={n}\ne={e}" for n, e in keys) + "\n" + rest)


# ---------- pictures ----------
def png(b):
    out = []; at = 8; parts = []; data = []; head = None; bad = 0
    while at + 8 <= len(b):
        n, k = struct.unpack(">I4s", b[at:at + 8]); body = b[at + 8:at + 8 + n]
        if not k.isalpha() or len(body) < n: break
        parts.append(k.decode()); bad += zlib.crc32(k + body) != int.from_bytes(b[at + 8 + n:at + 12 + n]); at += 12 + n
        if k == b"IHDR" and len(body) == 13: head = struct.unpack(">IIBBBBB", body)
        elif k == b"IDAT": data.append(body)
        elif k in (b"tEXt", b"iTXt", b"zTXt"):
            key, _, v = body.partition(b"\0"); v = zlib.decompressobj().decompress(v[1:], 9999) if k == b"zTXt" and len(v) > 2 else v; key.startswith((b"Raw profile", b"XML:com.adobe", b"date:", b"Software")) or out.append(("note", f"has a text note inside, {short(key.decode('latin1'), 20)}: {short(v.decode('utf8', 'replace').strip(chr(0)), 60)}", 2))
        elif k == b"IEND": break
        elif k not in (b"PLTE", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"pHYs", b"tIME", b"bKGD", b"sBIT", b"eXIf", b"hIST", b"acTL", b"fcTL", b"fdAT", b"cICP"): out.append(("chunk", f"has a part called {k.decode()} that normal PNGs don't have, {size(n)}", 3))
    if "IEND" not in parts: out.append(("damaged", "is a PNG that breaks off or has a broken part in it", 3))
    if bad: out.append(("damaged", f"{bad} of its parts have a wrong checksum", 3))
    if not head: return out + [("damaged", "the PNG header is broken", 3)], b[at:]
    w, h, depth, colour = head[:4]; ch = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(colour, 3); line = (w * depth * ch + 7) // 8 + 1; out.append(("image", f"is a PNG, {w} by {h} pixels" + (", with a palette" if colour == 3 else ", with transparency" if colour in (4, 6) else ""), 0))
    try: raw = zlib.decompressobj().decompress(b"".join(data), 48 << 20)
    except zlib.error: raw = b""; out.append(("damaged", "the pixels don't unpack", 3))
    if raw and not head[6]:
        if len(raw) > line * h + line: out.append(("taller", f"has pixels for {len(raw) // line} rows, but says it's {h} high: part of the picture is hidden", 3))
        elif len(raw) < line * h * .98 and len(raw) < 48 << 20: out.append(("damaged", f"has pixels for {len(raw) // line} of its {h} rows", 2))
        if np and depth == 8 and colour in (0, 2, 4, 6): out += pixels(unfilter(raw[:line * min(h, max(64, 1_500_000 // w))], line, ch), ch)
    return out, b[at:]


def unfilter(raw, line, ch):
    """The real pixel values behind a PNG's row filters."""
    rows = np.frombuffer(raw[:len(raw) // line * line], np.uint8).reshape(-1, line); kinds = rows[:, 0]; x = rows[:, 1:].astype(np.uint8).copy(); last = np.zeros(line - 1, np.uint8); stop = time.time() + .22
    for i, f in enumerate(kinds):
        r = x[i]
        if f == 1: r[:] = np.cumsum(r.reshape(-1, ch), axis=0, dtype=np.uint8).reshape(-1)
        elif f == 2: r += last
        elif f >= 3:
            a = r.tolist(); u = last.tolist()
            for j in range(len(a)):
                l = a[j - ch] if j >= ch else 0
                if f == 3: a[j] = (a[j] + (l + u[j] >> 1)) & 255
                else: c = u[j - ch] if j >= ch else 0; p = l + u[j] - c; pa, pb, pc = abs(p - l), abs(p - u[j]), abs(p - c); a[j] = (a[j] + (l if pa <= pb and pa <= pc else u[j] if pb <= pc else c)) & 255
            r[:] = a
        last = r
        if time.time() > stop: return x[:i + 1]
    return x


def pixels(x, ch):
    """Whether something is written in the lowest bits of the pixels."""
    out = []; p = x.reshape(x.shape[0], -1, ch); colours = ch - (ch in (2, 4))
    for name, sel in (("red, green and blue", p[:, :, :colours]), *((n, p[:, :, i:i + 1]) for i, n in enumerate(("red", "green", "blue")[:colours])), *((("the transparency", p[:, :, -1:]),) if ch in (2, 4) else ())):
        bits = (sel & 1).reshape(-1)[:8 * 4096]; bytes_ = np.packbits(bits).tobytes(); head = bytes_[:64]; good = 0
        while good < len(bytes_) and (32 <= bytes_[good] < 127 or bytes_[good] in (10, 13)): good += 1
        if good >= 8 and len(set(bytes_[:good])) > 3: out.append(("lsb", f"the lowest bits of {name} spell text: {short(bytes_[:good].decode(), 50)}", 3)); break
        if kind(head) not in ("data", "text", "exe", "bmp", "mp3") and len(set(head)) > 5: out.append(("lsb", f"the lowest bits of {name} start like a {kind(head)} file", 3)); break
    if ch in (2, 4) and (a := p[:, :, -1]).min() < 255:
        if len(np.unique(a)) <= 6 and a.min() >= 250 or (a == 0).any() and p[:, :, :colours][a == 0].any(): out.append(("alpha", "has colours under pixels that are see-through", 3))
    if not out and p.shape[0] > 40 and colours:
        low = (p[:, :, 0] & 1).astype(np.int8); flat = [float((low[y:y + 16] ^ np.roll(low[y:y + 16], 1, 1)).mean()) for y in range(0, p.shape[0] - 15, 16)]; busy = [float(np.abs(np.diff(p[y:y + 16, :, 0].astype(int), axis=1)).mean()) for y in range(0, p.shape[0] - 15, 16)]
        noisy = [f > .46 and b < 1.2 for f, b in zip(flat, busy)]; n = sum(noisy)
        if 0 < n < len(noisy) * .8: out.append(("lsb", f"the lowest bits are pure noise in {n * 100 // len(noisy)}% of the rows, in places where the picture itself is smooth", 2))
    return out


def jpg(b):
    out = []; at = 2; size_ = None
    while at + 4 <= len(b) and b[at] == 0xFF:
        m = b[at + 1]; n = int.from_bytes(b[at + 2:at + 4]); body = b[at + 4:at + 2 + n]
        if m == 0xDA: break
        if m == 0xFE: out.append(("note", f"has a comment inside: {short(body.decode('utf8', 'replace'), 70)}", 3))
        if m in (0xC0, 0xC1, 0xC2) and len(body) > 5: size_ = struct.unpack(">HH", body[1:5])
        at += 2 + n
    if size_: out.append(("image", f"is a JPEG photo, {size_[1]} by {size_[0]} pixels", 0))
    end = at; stop = len(b)
    while (end := b.find(b"\xff\xd9", end)) >= 0:
        rest = b[end + 2:]
        if not rest.startswith(b"\xff") or rest.startswith(b"\xff\xd8"): stop = end + 2; break
        end += 2
    return out, b[stop:]


EXIF = re.compile(r"^(Comment|User Comment|Image Description|Artist|Copyright|Author|Title|Subject|Keywords|GPS Position|XP \w+|Software|Creator|Description|Warning|Make|Camera Model Name|Create Date|Producer|Document Name|Lyrics\S*|Rating|Owner Name|Certificate|License|Instructions|Headline|Special Instructions|Contributor|Identifier)\s*: (.+)$", re.M)
def exif(path, k):
    out = []; dull = re.compile(r"^(?:Adobe|GIMP|Google|Picasa|Lavc|Lavf|\(none\)|Unknown|Copyright (?:\(c\) )?(?:19|20)\d\d|paint\.net|Skia|Mac OS)", re.I)
    for m in EXIF.finditer(tool("exiftool", "-m", "-fast2" if k == "mp4" else "-m", str(path), limit=5)):
        key, v = m[1], m[2].strip()
        if key == "GPS Position": out.append(("gps", f"knows where it was taken: {v}", 3))
        elif key in ("Make", "Camera Model Name", "Create Date", "Software", "Producer", "Creator"): out.append(("camera", f"{key.lower()}: {short(v, 50)}", 0))
        elif key == "Warning": out.append(("damaged", f"exiftool warns: {short(v, 60)}", 2))
        elif not dull.match(v): out.append(("note", f"{key.lower()} says: {short(v, 80)}", 2)); out += [(c, f"the {key.lower()} {x}", 3) for c, x in codes(v)]
    return out


# ---------- sound ----------
def wav(b):
    out = []; at = 12; fmt = None; data = b""
    while at + 8 <= len(b):
        k, n = b[at:at + 4], int.from_bytes(b[at + 4:at + 8], "little"); body = b[at + 8:at + 8 + n]
        if k == b"fmt ": fmt = struct.unpack("<HHIIHH", body[:16])
        elif k == b"data": data = body
        elif k not in (b"LIST", b"fact", b"bext", b"cue ", b"smpl", b"JUNK", b"id3 ", b"PEAK") and at + 8 + n <= len(b): out.append(("chunk", f"has an unusual part called {k.decode('latin1')!r}, {size(n)}", 2))
        at += 8 + n + (n & 1)
    if not fmt or not data: return out + [("damaged", "is a broken WAV file", 2)], b""
    ch, rate, bits = fmt[1], fmt[2], fmt[5]; secs = len(data) / max(1, ch * rate * bits // 8); out.append(("audio", f"is a sound of {secs:.0f} seconds, {rate} Hz, {ch} channel{'s' * (ch > 1)}", 0))
    if bits not in (8, 16) or ch < 1 or not rate: return out, b[at:]
    if not np: return out, b""
    x = np.frombuffer(data[:len(data) // (bits // 8) * (bits // 8)], np.int16 if bits == 16 else np.uint8)[:40_000_000]; low = np.packbits((x[:8 * 2048] & 1).astype(np.uint8)).tobytes(); good = 0
    while good < len(low) and 32 <= low[good] < 127: good += 1
    if good >= 8 and len(set(low[:good])) > 3: out.append(("lsb", f"the lowest bits of the samples spell text: {short(low[:good].decode(), 50)}", 3))
    x = x[:len(x) // ch * ch].reshape(-1, ch).astype(np.float32); x -= x.mean(0)
    if ch == 2:
        d = np.abs(x[:, 0] - x[:, 1]).mean() / (np.abs(x).mean() + 1); s = np.abs(x[:, 0] + x[:, 1]).mean() / (np.abs(x).mean() + 1)
        if d < .02 and d > 0: out.append(("channels", "left and right are almost the same, but not quite", 3))
        elif s < .1: out.append(("channels", "left and right cancel each other out", 3))
    m = x[:, 0]; w = 1024; m = m[:len(m) // w * w][:w * 6000]
    if len(m) >= w * 20:
        f = np.abs(np.fft.rfft(m.reshape(-1, w) * np.hanning(w), axis=1)); hz = np.fft.rfftfreq(w, 1 / rate); loud = f.sum(1); on = loud > (loud.max() * .12); flips = int((on[1:] != on[:-1]).sum()); top = hz[f.argmax(1)][on]; tones = collections.Counter((top // (rate / w * 2)).astype(int).tolist()); few = sum(v for _, v in tones.most_common(3)) / max(1, len(top))
        dtmf = [697, 770, 852, 941, 1209, 1336, 1477, 1633]; near = lambda v: min(abs(v - d) for d in dtmf) < rate / w * .8; second = f.copy(); second[np.arange(len(f)), f.argmax(1)] = 0
        if len(top) > 6 and np.mean([near(v) for v in top]) > .75 and np.mean([(300 < v < 1000) for v in top]) < .98 and len(tones) > 2: out.append(("dtmf", "is made of the tones of a phone's number keys", 3))
        elif few > .85 and flips > 16: out.append(("morse", f"is one tone going on and off {flips // 2} times, like Morse", 3))
        elif 1050 < np.median(top) < 2350 and np.mean((top > 1050) & (top < 2400)) > .93 and secs > 15: out.append(("sstv", "stays between 1100 and 2300 Hz the whole time, like a picture sent as sound (SSTV)", 3))
        high = f[:, hz > rate * .3].sum(1) / (loud + 1); share = float(np.mean(high > .25)); drawn = f[:, (hz > 3500) & (hz < rate / 2 - 300)]; blocky = float((drawn > drawn.mean() * 6).mean())
        if .03 < share < .9 and blocky > .015 or share > .5: out.append(("spectrogram", "has a lot going on in the high tones, where speech and music have little", 2))
    return out, b[at:] if at < len(b) else b""


# ---------- archives, documents ----------
def zip_(b, path, name, deep):
    out = []; k = kind(b, name); more = []
    try: z = zipfile.ZipFile(io.BytesIO(b)); infos = z.infolist()
    except (zipfile.BadZipFile, ValueError, NotImplementedError, struct.error) as e: return [("damaged", f"is a zip that won't open: {short(e, 60)}", 3), *([("zip-entries", f"has {b.count(b'PK' + bytes([3, 4]))} files in it if you count by hand", 1)] if b.count(b"PK\x03\x04") else [])], b"", []
    names = [i.filename for i in infos]; locked = [i for i in infos if i.flag_bits & 1]; first = b.count(b"PK\x03\x04")
    if any(n.startswith("word/") or n.startswith("xl/") or n.startswith("ppt/") for n in names): out.append(("office", "is an Office document: " + ("with macros" if any("vbaProject" in n for n in names) else f"{len([n for n in names if 'media/' in n])} pictures inside"), 2 + any("vbaProject" in n for n in names)))
    elif "AndroidManifest.xml" in names: out.append(("apk", f"is an Android app, {len(names)} files" + (", with native code" if any(n.endswith(".so") for n in names) else ""), 2))
    elif k == "jar" or "META-INF/MANIFEST.MF" in names: out.append(("jar", f"is a Java program, {len([n for n in names if n.endswith('.class')])} classes", 2))
    else: out.append(("zip", f"is a zip with {len(names)} file{'s' * (len(names) != 1)}: {short(', '.join(names), 80)}", 1))
    if locked:
        aes = any(i.compress_type == 99 for i in locked); out.append(("zip-locked", f"{len(locked)} of {len(names)} files need a password ({'AES' if aes else 'the old zip encryption'})", 3))
        if not aes and (any(not i.flag_bits & 1 and not i.is_dir() for i in infos) or any(re.search(r"\.(png|jpe?g|pdf|xml|svg|exe|zip|gif)$", i.filename, re.I) for i in locked)): out.append(("zip-known", "the old zip encryption gives way if you know a dozen bytes of one of the files, and here you can", 3))
        crc = [i for i in locked if i.file_size <= 6 and i.file_size]
        if crc: out.append(("zip-crc", f"{len(crc)} locked files are only {crc[0].file_size} bytes long, and the zip gives away their checksums", 3))
    if z.comment: out.append(("note", f"the zip has a comment: {short(z.comment.decode('utf8', 'replace'), 70)}", 3))
    if first > len(infos): out.append(("hidden-entry", f"has {first} files in it, but lists only {len(infos)}", 3))
    if any(n.startswith(".git/") or "/.git/" in n for n in names): out.append(("git", "has a whole git history inside", 3))
    if deep and not locked:
        for i in sorted((i for i in infos if not i.is_dir() and 0 < i.file_size < 12 << 20), key=lambda i: (bool(re.search(r"(^|/)(\.git|META-INF|res|node_modules|__MACOSX)/|\.(class|xml|rels|dex|arsc)$", i.filename)), i.file_size))[:8]:
            if re.search(r"(^|/)(\.git|META-INF|res|node_modules|__MACOSX)/|\.(class|rels|dex|arsc)$", i.filename): continue
            try: more.append((i.filename, z.read(i)))
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error, EOFError, OSError): pass
    return out, b[:0], more


def pages(path): return tool("pdftotext", "-layout", str(path), "-", limit=6)
def pdf(b):
    out = []; ends = b.count(b"%%EOF"); text_ = b
    for m in list(re.finditer(rb"stream\r?\n", b))[:400]:
        try: text_ += zlib.decompressobj().decompress(b[m.end():m.end() + (2 << 20)], 2 << 20)
        except zlib.error: pass
    out.append(("pdf", f"is a PDF with {max(1, len(re.findall(rb'/Type\s*/Page[^s]', text_)))} pages", 0))
    if ends > 1: out.append(("pdf-older", f"was saved {ends} times, so {ends - 1} older version{'s are' if ends > 2 else ' is'} still inside", 3))
    for tag, r, x, w in (("pdf-script", rb"/JavaScript|/JS\b", "has JavaScript in it", 3), ("pdf-attached", rb"/EmbeddedFile", "has another file attached inside", 3), ("pdf-locked", rb"/Encrypt\b", "is locked with a password", 3), ("pdf-form", rb"/AcroForm", "has a form", 1), ("pdf-invisible", rb"\b3 Tr\b", "has text that's written but not drawn", 3), ("pdf-white", rb"\b1 1 1 rg\b(?:(?!\brg\b).){0,300}?T[jJ]", "has white text", 2), ("pdf-layers", rb"/OCG\b", "has layers that can be switched off", 2)):
        if re.search(r, text_, re.S): out.append((tag, x, w))
    pics = len(re.findall(rb"/Subtype\s*/Image", text_)); out += [("pdf-pictures", f"has {pics} pictures inside", 1)] if pics else []
    end = b.rfind(b"%%EOF"); return out, b[end + 7:] if end > 0 else b""


# ---------- network ----------
def pcap(path):
    jobs = {"stats": ("tshark", "-n", "-r", str(path), "-q", "-z", "io,phs"), "rows": ("tshark", "-n", "-r", str(path), "-c", "60000", "-T", "fields", "-E", "separator=\t", *(x for f in ("ip.src", "ip.dst", "dns.qry.name", "http.request.method", "http.request.uri", "icmp.type", "data.len", "usbhid.data", "usb.capdata", "tcp.dstport", "http.authorization", "ftp.request.command", "ftp.request.arg", "http.content_type", "tls.handshake.extensions_server_name", "ip.ttl", "udp.dstport") for x in ("-e", f)))}
    got = {k: f.result() for k, f in {k: POOL.submit(tool, *c, limit=9) for k, c in jobs.items()}.items()}; out = []; rows = [(r.split("\t") + [""] * 17)[:17] for r in got["rows"].splitlines()]; seen = re.findall(r"^\s*(\S+)\s+frames:(\d+)", got["stats"], re.M); count = {}
    for k, n in seen: count[k] = max(count.get(k, 0), int(n))
    total = count.get("frame") or max(count.values(), default=len(rows)); named = [k for k in count if k not in ("frame", "eth", "ip", "ipv6", "tcp", "udp", "data", "data-text-lines", "sll", "usb", "_ws.malformed", "tcp.segments", "raw", "media", "urlencoded-form")]; pairs = collections.Counter(tuple(sorted(r[:2])) for r in rows if r[0])
    out.append(("pcap", f"is a network recording of {total} packets" + (f": mostly {', '.join(k.upper() for k in sorted(named, key=lambda k: -count[k])[:4])}" if named else ""), 1))
    if pairs: (a, b_), n = pairs.most_common(1)[0]; out.append(("talk", f"{a} and {b_} talk the most, {n} packets", 1))
    ask = [r[2] for r in rows if r[2]]; long = [q for q in ask if any(len(p) > 24 for p in q.split("."))]; base = collections.Counter(".".join(q.split(".")[-2:]) for q in ask)
    if len(set(long)) > 3 or base and base.most_common(1)[0][1] > 25 and len({q for q in ask if q.endswith(base.most_common(1)[0][0])}) > 20: out.append(("dns-tunnel", f"looks up {len(set(ask))} different names under {base.most_common(1)[0][0]}, like {short(max(set(long) or set(ask), key=len), 50)}", 3))
    icmp = collections.Counter(r[6] for r in rows if r[5]); ttl = {r[15] for r in rows if r[5]}
    if icmp and (len(icmp) > 2 or len(ttl) > 6 or any(k and int(k.split(",")[0]) not in (0, 32, 48, 56) for k in icmp)): out.append(("icmp-data", f"the pings carry data of unusual sizes ({sum(icmp.values())} pings)" if len(ttl) <= 6 else f"the pings have {len(ttl)} different TTL values", 3))
    keys = [r[7] or r[8] for r in rows if r[7] or r[8]]
    if keys: n = collections.Counter(len(k.replace(":", "")) // 2 for k in keys).most_common(1)[0][0]; out.append(("usb-keys", f"has {len(keys)} USB input reports of {n} bytes, " + ("the size a keyboard sends" if n == 8 else "the size a mouse sends" if n in (3, 4, 5, 6, 7) else "from some input device"), 3))
    elif count.get("usb") or "usb" in dict(seen): out.append(("usb", f"is USB traffic" + (", with a disk being read" if any("scsi" in k or "usbms" in k for k in count) else ""), 3))
    if any("user_dlt" in k for k in count):      # a private packet type, so tshark can't say what it is
        raw = Path(path).read_bytes()[:MOST]; n = raw.count(b"USBC"); out.append(("usb", f"is raw traffic of a USB disk: {n} commands (USBC) with their answers and data between them", 3) if n > 2 and b"USBS" in raw else ("odd-packets", f"has a private packet type that Wireshark can't read by itself. The first packet starts with {raw[40:52].hex(' ')}", 2))
    web = [r for r in rows if r[3]]
    if web: posts = [r for r in web if r[3] == "POST"]; out.append(("http", f"has {len(web)} web requests in the clear" + (f", {len(posts)} of them send something" if posts else "") + f", like {short(max((r[4] for r in web), key=len), 50)}", 2))
    if any(r[10] for r in rows) or any(r[11].upper() in ("USER", "PASS") for r in rows) or any(k in count for k in ("telnet",)): out.append(("logins", "has a login in the clear", 3))
    if any(r[11].upper() in ("RETR", "STOR") for r in rows): out.append(("ftp", "moves files over FTP: " + short(", ".join(r[12] for r in rows if r[11].upper() in ("RETR", "STOR")), 60), 3))
    if any(k in count for k in ("smb", "smb2")): out.append(("smb", "has Windows file sharing in it" + (", with a login" if "ntlmssp" in count else ""), 2))
    if any(k in count for k in ("wlan", "eapol")): out.append(("wifi", "is recorded from Wi-Fi" + (", with a password handshake in it" if "eapol" in count else ""), 3))
    if "tls" in count and not web: out.append(("tls", "is mostly encrypted (TLS)" + (f", to {short(', '.join({r[14] for r in rows if r[14]}), 60)}" if any(r[14] for r in rows) else ""), 1))
    if any(k in count for k in ("rtp", "sip")): out.append(("voice", "has a phone call in it", 3))
    if any(k in count for k in ("modbus", "mbtcp", "s7comm", "dnp3", "enip", "opcua", "bacnet", "mqtt")): out.append(("ics", "has machine control traffic: " + ", ".join(k for k in count if k in ("modbus", "mbtcp", "s7comm", "dnp3", "enip", "opcua", "bacnet", "mqtt")), 3))
    odd = collections.Counter(r[9] or r[16] for r in rows if r[6] and (r[9] or r[16]))
    if odd: port, n = odd.most_common(1)[0]; out.append(("raw-data", f"port {port} carries {n} packets of plain data that isn't a known protocol", 2))
    return out


# ---------- programs ----------
def program(b, path, k):
    out = []; words = runs(b, 5); join = "\n".join(words); low = join.lower()
    if k == "elf":
        f = {n: POOL.submit(tool, *c) for n, c in {"head": ("readelf", "-hW", str(path)), "seg": ("readelf", "-lW", str(path)), "sym": ("readelf", "-sW", "--dyn-syms", str(path)), "dyn": ("readelf", "-dW", str(path)), "sec": ("readelf", "-SW", str(path))}.items()}; r = {n: x.result() for n, x in f.items()}
        cpu = (re.search(r"Machine:\s+(.+)", r["head"]) or [0, "unknown"])[1]; named = ".symtab" in r["sec"]; still = "INTERP" not in r["seg"]; names = set(re.findall(r"\s([A-Za-z_]\w+)(?:@\S+)?(?: \(\d+\))?$", r["sym"], re.M)); own = [n for n in re.findall(r"FUNC\s+(?:GLOBAL|LOCAL)\s+DEFAULT\s+\d+ (\w+)$", r["sym"], re.M) if not n.startswith("_") and n not in ("deregister_tm_clones", "register_tm_clones", "frame_dummy", "main")]
        out.append(("elf", f"is a Linux program for {short(cpu.replace('Advanced Micro Devices ', ''), 24)}" + (", with its function names" if named else ", with the names taken out") + (", everything built in" if still else ""), 1))
        if own and named and not still: out.append(("names", f"its own functions are called {short(', '.join(dict.fromkeys(own)), 90)}", 2))
        weak = [x for x, yes in (("no stack canary", "__stack_chk_fail" not in names and not still), ("fixed addresses", "EXEC (Executable" in r["head"]), ("a stack that can run code", bool(re.search(r"GNU_STACK.*RWE", r["seg"])))) if yes]
        if names & {"gets", "strcpy", "strcat", "__isoc99_scanf", "scanf", "read", "sprintf"} and weak: out.append(("pwnable", f"reads input with {', '.join(sorted(names & {'gets', 'strcpy', 'strcat', 'scanf', '__isoc99_scanf', 'read', 'sprintf'}))} and has {', '.join(weak)}", 2))
        for tag, want, x in (("compare", {"strcmp", "strncmp", "memcmp", "strcasecmp"}, "compares your input with something in one go"), ("ptrace", {"ptrace"}, "checks if a debugger is watching"), ("weak-random", {"srand", "rand"}, "uses rand()"), ("network", {"socket", "connect"}, "talks to the network"), ("self-change", {"mprotect"}, "can change its own code while running")):
            if names & want: out.append((tag, x, 2))
    elif k == "exe": out.append(("exe", "is a Windows program" + (", made with .NET" if "mscoree.dll" in low or "_corexemain" in low else ""), 2)); out += [("dotnet", "is a .NET program, which turns back into readable code", 3)] if "mscoree.dll" in low else []
    if b"UPX!" in b: out.append(("upx", "is packed with UPX", 3))
    if "pyinstaller" in low or "_meipass" in low or b"PYZ-00.pyz" in b: out.append(("pyinstaller", "is a Python program packed into one file", 3))
    if b"Go build ID" in b or "runtime.goexit" in join: out.append(("go", "is written in Go", 2))
    elif "rust_panic" in join or "/rustc/" in join: out.append(("rust", "is written in Rust", 2))
    said = [w for w in words if re.search(r"(?i)\b(?:flag|password|passwd|correct|wrong|congrat|nope|secret|licen[cs]e|serial|enter|access|key)\b", w) and 5 < len(w) < 90 and not re.search(r"^[_.]|GLIBC|\.c$|pthread|%s:", w)]
    if said: out.append(("says", "has these words in it: " + short(" / ".join(dict.fromkeys(said)), 110), 2))
    blobs = [w for w in words if 20 <= len(w) <= 400 and codes(w) and not re.search(r"^[A-Za-z_]+$|[._]{2}|GLIBC", w)][:2]; out += [(codes(w)[0][0], f"has a string that {codes(w)[0][1]}: {short(w, 40)}", 2) for w in blobs]
    if entropy(b[:1 << 20]) > 7.6 and b"UPX!" not in b: out.append(("packed", "is almost all noise inside, so it's packed or encrypted", 3))
    return out


def pyc(b): return [("pyc", "is compiled Python, which turns back into readable code", 3)] + [(k, f"the code {x}", w) for k, r, x, w in SIGNS if re.search(r, "\n".join(runs(b, 3)))]


# ---------- disks, databases, Windows ----------
def disk(b, path):
    out = []; n = os.path.getsize(path) if path else len(b); parts = [struct.unpack("<B3xB3xII", b[446 + i * 16:462 + i * 16]) for i in range(4)] if b[510:512] == b"\x55\xaa" else []; parts = [p for p in parts if p[1] and p[3] and p[2] * 512 < n]; starts = [p[2] * 512 for p in parts] or [0]
    if parts: end = max((p[2] + p[3]) * 512 for p in parts); out.append(("disk", f"is a disk of {size(n)} with {len(parts)} partition{'s' * (len(parts) > 1)}", 1)); out += [("disk-gap", f"has {size(n - end)} after its last partition", 2)] if n - end > 1 << 20 else []
    else: out.append(("disk", f"is a disk image of {size(n)}", 1))
    for at in starts:
        if b[at + 1080:at + 1082] == b"\x53\xef":
            name = b[at + 1024 + 120:at + 1024 + 136].split(b"\0")[0].decode("latin1"); out.append(("ext", f"has a Linux file system (ext)" + (f" named {name}" if name else ""), 1)); where = f"{path}" + (f"?offset={at}" if at else "")
            if path: a = POOL.submit(tool, "debugfs", "-R", "lsdel", where); c = tool("debugfs", "-R", "ls -d -r -l /", where); gone = len(re.findall(r"^\s*\d+\s+\d+\s+\d+", a.result(), re.M)); lost = len(re.findall(r"^\s*<", c, re.M)); out += [("deleted", f"{max(gone, lost)} deleted file{'s' * (max(gone, lost) != 1)} can still be seen", 3)] if gone or lost else []
        elif b[at + 54:at + 59] == b"FAT16" or b[at + 82:at + 87] == b"FAT32" or b[at + 54:at + 59] == b"FAT12":
            sect, per, res, fats, ents, _, _, per16 = struct.unpack("<HBHBHHBH", b[at + 11:at + 24]); per32 = int.from_bytes(b[at + 36:at + 40], "little"); root = at + (res + fats * (per16 or per32)) * sect; span = b[root:root + (ents * 32 if ents else sect * per * 4)]
            rows = [span[i:i + 32] for i in range(0, len(span), 32) if span[i:i + 1] not in (b"", b"\0") and span[i + 11] != 15]; gone = [r for r in rows if r[0] == 0xE5]; out.append(("fat", f"has a FAT file system, {len(rows) - len(gone)} entries in the main folder", 1))
            if gone: out.append(("deleted", f"{len(gone)} deleted file{'s' * (len(gone) > 1)} can still be seen: {short(', '.join('?' + r[1:8].decode('latin1').strip() + '.' + r[8:11].decode('latin1').strip() for r in gone), 60)}", 3))
        elif b[at + 3:at + 7] == b"NTFS": out.append(("ntfs", "has a Windows file system (NTFS), which can hide data in extra streams", 2))
    if b[32769:32774] == b"CD001": out.append(("iso", "is a CD image", 1))
    if b"LUKS\xba\xbe" in b[:1 << 22]: out.append(("luks", "has an encrypted (LUKS) part", 3))
    return out


def sqlite(b, path):
    import sqlite3
    out = []; page = int.from_bytes(b[16:18]) or 65536; page = 65536 if page == 1 else page; free = int.from_bytes(b[36:40]); wal = b[18] == 2
    try:
        db = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True, timeout=1); q = lambda s: db.execute(s).fetchall(); tables = [r[0] for r in q("select name from sqlite_master where type='table'")]; counts = {}
        for t in tables[:40]:
            i = '"' + t.replace('"', '""') + '"'
            try:
                counts[t], top, low = q(f"select count(*), max(rowid), min(rowid) from {i}")[0]
                if counts[t] and top - low + 1 > counts[t] and top - low < counts[t] * 3 + 40: out.append(("sqlite-gap", f"table {t} has gaps in its numbering, {top - low + 1 - counts[t]} rows are missing", 3))
            except sqlite3.Error: pass
        out.insert(0, ("sqlite", f"is a database: {short(', '.join(f'{k} ({v})' for k, v in counts.items()), 100)}", 1)); db.close()
    except sqlite3.Error as e: out.append(("damaged", f"is a database that won't open: {short(e, 50)}", 3))
    slack = 0
    for at in range(0, min(len(b), 24 << 20), page):
        h = at + (100 if at == 0 else 0)
        if b[h:h + 1] == b"\x0d": n = int.from_bytes(b[h + 3:h + 5]); top = int.from_bytes(b[h + 5:h + 7]) or page; slack += len(re.findall(rb"[\x20-\x7e]{12,}", b[h + 8 + 2 * n:at + top])) + bool(int.from_bytes(b[h + 1:h + 3]))
    if free or slack: out.append(("sqlite-deleted", f"still has bytes of deleted rows in it" + (f", {free} whole pages" if free else ""), 3))
    return out


def evtx(b, path):
    text_ = b[:MOST].decode("utf-16le", "ignore"); n = b.count(b"\x2a\x2a\0\0"); out = [("evtx", f"is a Windows event log with about {n} events", 2)]; hit = [w for w in ("powershell", "EncodedCommand", "schtasks", "mimikatz", "certutil", "rundll32", "4624", "Invoke-") if w.lower() in text_.lower() or w.encode("utf-16le") in b]
    return out + ([("powershell", f"mentions {', '.join(hit)}", 3)] if hit else [])


# ---------- one file, then all of them ----------
def tail(rest):
    """What comes after the end of a file."""
    rest = rest.strip(b"\0\r\n") if len(rest) < 1 << 20 else rest
    if len(rest) < 8: return []
    k = kind(rest); return [("appended", f"has {size(len(rest))} after its end" + (f", starting like a {k} file" if k not in ("data", "text") else f": {short(rest[:200].decode('utf8', 'replace'), 60)}" if k == "text" else ""), 3)]


def look(name, b, path=None, deep=True):
    """The facts of one file, as (tag, text, weight)."""
    k = kind(b, name); more = []; ext = Path(name).suffix.lower().lstrip("."); out = []
    try:
        if k == "png": out, rest = png(b); out += tail(rest)
        elif k == "jpg": out, rest = jpg(b); out += tail(rest)
        elif k == "wav": out, rest = wav(b); out += tail(rest)
        elif k in ("zip", "jar"): out, _, more = zip_(b, path, name, deep)
        elif k == "pdf": out, rest = pdf(b); out += tail(rest); out += [x for x in text(pages(path).encode(), "") if x[0] not in ("text", "log", "weblog", "html", "json", "email", "points")] if path else []
        elif k == "pcap" and path: out = pcap(path)
        elif k in ("elf", "exe"): out = program(b, path, k) if path else [(k, "is a program", 1)]
        elif k == "disk": out = disk(b, path)
        elif k == "sqlite" and path: out = sqlite(b, path)
        elif k == "evtx": out = evtx(b, path)
        elif k == "pyc": out = pyc(b)
        elif k == "gz":
            inner = zlib.decompressobj(31).decompress(b, MOST); more = [(name.removesuffix(".gz") if name.endswith(".gz") else "inside", inner)]; out = [("gz", f"is packed with gzip, {size(len(inner))} inside", 0)]
        elif k == "tar":
            with tarfile.open(fileobj=io.BytesIO(b)) as t: infos = t.getmembers(); out = [("tar", f"is a tar with {len(infos)} files: {short(', '.join(i.name for i in infos), 80)}", 1)]; out += [("git", "has a whole git history inside", 3)] if any("/.git/" in "/" + i.name for i in infos) else []; more = [(i.name, t.extractfile(i).read()) for i in infos if i.isfile() and i.size < 12 << 20 and "/.git/" not in "/" + i.name][:8] if deep else []
        elif k == "text": out = text(b, name) + (pem(b)[1:] if b"-----BEGIN " in b else [])
        elif k == "pem": out = pem(b)
        elif k in ("mp3", "flac", "ogg"): out = [("audio", f"is a sound ({k}), {size(len(b))}", 1)]
        elif k == "midi": out = [("midi", "is a MIDI file: notes with exact pitches, lengths and strengths, which can all stand for letters", 3)]
        elif k == "gif": n = len(re.findall(rb"\x21\xf9\x04", b)); wait = re.findall(rb"\x21\xf9\x04.(..)", b, re.S); out = [("gif", f"is a GIF with {n} frames" + (f", shown for {len(set(wait))} different lengths of time" if len(set(wait)) > 2 else ""), 2 + (len(set(wait)) > 2))] + tail(b[b.rfind(b";") + 1:])
        elif k == "data":
            e = entropy(b[:4 << 20]); out = [("noise" if e > 7.5 and len(b) > 300 else "data", f"isn't a known kind of file, {size(len(b))}" + (", and it's all noise, like something encrypted or packed" if e > 7.5 and len(b) > 300 else ""), 2)]
            if len(b) >= 32 and len(b) % 16 == 0: blocks = [b[i:i + 16] for i in range(0, min(len(b), 1 << 20), 16)]; same = len(blocks) - len(set(blocks)); out.append(("ecb", f"{same} of its 16-byte blocks appear more than once", 3) if same > 1 and e > 5 else ("blocks", "its length is a whole number of 16-byte blocks", 1))
            if len(b) > 64:
                top, n = collections.Counter(b[:1 << 20]).most_common(1)[0]
                for h, x in MAGIC:
                    key = bytes(p ^ q for p, q in zip(h, b)) if len(h) > 3 else b""
                    if key and len(set(key)) == 1 and key[0]: out.append(("xor", f"turns into a {x} file if every byte is xored with 0x{key[0]:02x}", 3)); break
                    if len(h) > 3 and b[:len(h)][::-1] == h or b[-len(h):] == h[::-1]and len(h) > 3: out.append(("reversed", f"looks like a {x} file written backwards", 3)); break
        else: out = [(k, f"is a {k} file, {size(len(b))}", 1)]
    except (struct.error, ValueError, IndexError, KeyError, OSError, MemoryError, zlib.error, tarfile.TarError, EOFError) as e: out.append(("damaged", f"is a {k} file that can't be read all the way ({type(e).__name__})", 2))
    alike = {"jpeg": "jpg", "apk": "jar", "docx": "zip", "xlsx": "zip", "pptx": "zip", "odt": "zip", "pcapng": "pcap", "cap": "pcap", "db": "sqlite", "dll": "exe", "tgz": "gz", "htm": "text", "tif": "tiff"}; known = {x for _, x in MAGIC} | {"wav", "webp", "mp4", "jar"}
    if ext in known | set(alike) and alike.get(ext, ext) != k and k != "text" and not (k == "zip" and ext == "jar"): out.append(("wrong-name", f"is called .{ext}, but inside it's {'not that at all' if k == 'data' else 'a ' + k + ' file'}", 3))
    if k not in ("text", "elf", "exe", "zip", "jar", "disk", "pcap", "gz", "tar", "sqlite", "pdf"):
        for h, x in MAGIC:
            if len(h) >= 4 and x not in (k, "pem") and (at := b.find(h, 64)) > 0 and not any(t == "appended" for t, *_ in out) and not (k == "jpg" and x == "jpg"): out.append(("inside", f"has a {x} file inside, starting at byte {at}", 3)); break
    if path and k in ("jpg", "png", "pdf", "mp3", "mp4", "gif", "tiff", "webp", "ole", "flac", "ogg", "wav", "heic"): out += exif(path, k)
    seen = [m.decode("latin1") for m in dict.fromkeys(FLAG.findall(b[:MOST])) if re.search(rb"(?i)flag|ctf|^\w{2,10}\{\w*[_\d]", m)][:3] if k != "text" or not re.search(r"\.(py|js|c|cpp|java|php|css|html|sol)$", name) else []
    if seen: out.append(("flag-like", f"has something shaped like a flag in plain sight, which can also be bait: {short(' '.join(seen), 70)}", 3))
    return [(t, x, w) for t, x, w in dict.fromkeys(out)], more


def main_(path, most=3600):
    """The main routine of a program as readable instructions, and the ones it calls. It's only read, never run."""
    out = tool("objdump", "-d", "-M", "intel", "--no-show-raw-insn", "-j", ".text", str(path), limit=6)[:9_000_000]; parts = {m[1]: m[2] for m in re.finditer(r"^[0-9a-f]+ <([^>]+)>:\n(.*?)(?=^[0-9a-f]+ <|\Z)", out, re.S | re.M)}
    tidy = lambda s: "\n".join(re.sub(r"\s+", " ", l.split(":\t", 1)[1]).strip() for l in s.splitlines() if ":\t" in l and not re.search(r"\t(?:nop|endbr64|leave|push|pop|cs nop)\b", l))
    todo, seen, text_ = ["main"], set(), ""
    if "main" not in parts:      # the names were taken out: the start code hands main over just before it calls libc
        whole = "\n".join(parts.values()); m = re.search(r"\brdi,(?:\[rip\+0x[0-9a-f]+\]\s+# |0x)([0-9a-f]+)[^\n]*\n(?:[^\n]*\n){0,3}?[^\n]*\bcall\b", whole); todo = [m[1]] if m else []; rows = whole.splitlines(); where = {l.split(":", 1)[0].strip(): i for i, l in enumerate(rows)}
        def part(at):
            i = where.get(at); out = []
            while i is not None and i < len(rows) and len(out) < 400: out.append(rows[i]); i = None if re.search(r"\t(?:ret|hlt)\b", rows[i]) else i + 1
            return "\n".join(out)
    else: part = lambda n: parts.get(n, "")
    while todo and len(text_) < most:
        n = todo.pop(0)
        if n in seen or not (body := part(n)): continue
        seen.add(n); text_ += f"{n}:\n{tidy(body)}\n"; todo += re.findall(r"\bcall\s+[0-9a-f]+ <([^>@+]+)>", body) if "main" in parts else re.findall(r"\bcall\s+([0-9a-f]+) <(?![^>]*@)", body)
    return text_[:most]


def peek(files, most=2600):
    """A few lines out of the files themselves, for the AI: the start of a text, the telling words of a program."""
    out = []; files = list(files)[:12]
    for p in map(Path, files):
        b = p.open("rb").read(4 << 20); k = kind(b, p.name); inner = [(p.name, k, b)]
        if k == "zip":
            try: inner = [(f"{p.name} › {n}", kind(d, n), d) for n, d in zip_(b, p, p.name, True)[2]]
            except Exception: inner = []
        look_at = p; hold = None
        if b[:2] == b"\x1f\x8b":
            try: d = zlib.decompressobj(31).decompress(p.open("rb").read(32 << 20), 48 << 20)
            except zlib.error: d = b""
            k = kind(d, p.stem); inner = [(p.stem, k, d)]
            if k == "pcap": import tempfile; hold = tempfile.NamedTemporaryFile(prefix="gambit-", suffix=".pcap"); hold.write(d); hold.flush(); look_at = Path(hold.name)
        if k == "pcap":
            kinds = {}; lines = [re.sub(r"\s+", " ", l).strip()[:150] for l in tool("tshark", "-n", "-r", str(look_at), "-c", "6000", limit=6).splitlines()]      # a few packets of every kind, not only the first ones
            for l in lines: w = l.split(" "); kinds.setdefault(w[5] if len(w) > 6 else "", []).append(l)
            show = [l for v in kinds.values() for l in sorted(dict.fromkeys(v), key=lambda l: -len(set(l)))[:max(4, 34 // len(kinds))]]; inner = []; show and out.append((p.name, k, "\n".join(show[:40])))
        for n, k, d in inner[:6]:
            if k == "elf" and n == p.name and (m := main_(p)): out.append((n + ", its main routine", k, m))
            t = d[:40000].decode("utf8", "replace") if k in ("text", "pem") else "\n".join(dict.fromkeys(w for w in runs(d, 6) if not re.search(r"GLIBC|GCC|^[._]|\.c$|crtstuff|_start|_fini|_ITM", w))) if k in ("elf", "exe", "data", "jar", "pyc") else pages(p) if k == "pdf" and n == p.name else ""
            if k == "text" and len(t) > most: t = t[:most * 2 // 3] + "\n[...]\n" + t[-most // 3:]
            if t.strip(): out.append((n, k, t))
    each = most * 2 // max(1, len(out)); return "\n".join(f"--- from {n} ({k}) ---\n{t[:max(300, min(most, each))]}" for n, k, t in out)[:most * 3]


def study(files):
    """All the facts of all the files. Files packed in other files are looked at too, one level down."""
    def one(p):
        p = Path(p); b = p.open("rb").read(MOST)
        try: out, more = look(p.name, b, p)
        except Exception as e: print(f"{p.name}: {type(e).__name__}: {e}", file=sys.stderr, flush=True); out, more = [("odd", f"is {len(b):,} bytes and doesn't read like a normal {kind(b, p.name)} file", 2)], []
        rows = [{"file": p.name, "tag": t, "text": x, "weight": w} for t, x, w in out]
        for n, d in more:
            tmp = None
            if kind(d, n) in ("elf", "exe", "pcap", "sqlite", "jpg", "png", "pdf", "disk", "mp3"):
                import tempfile; f = tempfile.NamedTemporaryFile(prefix="gambit-", suffix=Path(n).suffix[:8]); f.write(d); f.flush(); tmp = f
            rows += [{"file": f"{p.name} › {n}", "tag": t, "text": x, "weight": w} for t, x, w in look(n, d, Path(tmp.name) if tmp else None, deep=False)[0]]
            if tmp: tmp.close()
        return rows
    rows = [r for f in [cf.ThreadPoolExecutor(6).submit(one, f) for f in list(files)[:40]] for r in f.result()]
    once = {}; [once.setdefault((r["file"], r["tag"]), []).append(r) for r in rows if r["tag"] != "camera"]; rows = [{**v[0], "text": v[0]["text"] + (f" (and {len(v) - 1} more like it)" if len(v) > 1 and v[0]["tag"] != "note" else "" if len(v) < 2 else " / " + " / ".join(x["text"] for x in v[1:4] if x["text"][-20:] != v[0]["text"][-20:])).rstrip(" /")} for v in once.values()]
    for i, r in enumerate(rows, 1): r["id"] = f"f{i}"
    return rows


if __name__ == "__main__":
    t = time.time(); rows = study(sys.argv[1:]); took = time.time() - t
    for r in rows: print(f"{'*' * r['weight']:3} {r['tag']:15} {r['file']} {r['text']}")
    print(f"{len(rows)} facts in {took * 1000:.0f} ms")
