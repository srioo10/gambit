# gambit

Stuck at the start of a CTF challenge? Put it on the table. gambit looks at the files, shows you the ways in that make sense, and keeps track of which ones you've already ruled out.

It runs on your laptop. You use it on an iPad with the Pencil, or in any browser.

**You sketch what you've tried:**

![A blueprint page with a challenge on the left and a rough Pencil drawing on the right: mount it, only a list, crossed out, deleted files?](docs/drawing.png)

**A few seconds later it's a plan:**

![The same page with the drawing turned into paths. One is open and shows what to look at first, with dotted lines to the facts it rests on](docs/table.png)

(I made this challenge up for the pictures.)

## How it goes

1. Write what the challenge says and drop its files in.
2. Facts show up at once: "1 deleted file can still be seen". The first paths come with them, from a book of 84 moves that needs no AI.
3. About 6 seconds later the AI's paths arrive. Each one says why, and what to look at first. Dotted lines show which facts it rests on, and a path that rests on nothing is thrown out.
4. Cross a path out with the Pencil and it's dead. Tick it if it worked, circle it if you're on it.
5. Write down what you found, and the next steps grow from there.

It also does this:

- **Reads your drawing.** Boxes, arrows and crossed-out ideas become paths of your own, next to the AI's.
- **Brings back your old notes.** If you solved something like this before, your own commands are there. Tap one and it's on your laptop's clipboard.
- **Opens programs.** With [Ghidra](https://ghidra-sre.org) installed you get readable C in about 7 seconds.
- **Tells you when you're stuck.** After 15 minutes on one path it suggests the next.
- **Starts your writeup.** When it's solved you get a draft in your notes, with a map of what worked and what didn't.

It never solves the challenge or runs its files, and the only commands it shows are ones you wrote yourself.

## Start it

You need Python 3.12 or newer on Linux, and one AI agent: [Claude Code](https://claude.com/claude-code), Antigravity (`agy`, for Gemini) or [opencode](https://opencode.ai) with its free models. If you have more than one, Claude goes first, and at its limit the next one takes over. Without one you still get the facts, the book and your notes.

```
ln -s "$PWD/gambit.py" ~/.local/bin/gambit
gambit
```

`gambit` turns it on if it's off and gives you the link, for the laptop or an iPad on the same Wi-Fi. `gambit off` turns it off.

```
GAMBIT_NOTES=~/notes  gambit            your folder of notes and writeups
GAMBIT_AGENT="agy;opencode"  gambit    other agents, or another order
```

**Some CTFs don't allow AI.** Read the rules, and press "AI is on" to switch it off for that challenge.

The address has a secret in it, so others on the Wi-Fi can't guess it. It's plain http though, so use a network you trust. With AI on, your words and parts of the files go to the agent you chose.

## Does it help?

I wrote the test down before the code. It's 20 challenges from three events in 2026 that I never looked at, run once. The right way in had to be among the first three paths, and two AI judges (Opus and Gemini), who didn't know which list was whose, both had to agree.

| | right way in the first three |
|---|---|
| gambit | **16 of 20** |
| Claude Opus, asked plainly | 15 |
| Claude Sonnet, asked plainly | 11 |
| gambit's book, without AI | 7 |

It passed: the goal was 14, and more than any plain AI. But one challenge more than Opus is no real lead. The clearer difference is the very first path, which was right 11 times against 6 for Opus and 8 for Sonnet. I didn't set a goal for that one, so take it as a hint.

- First paths were there within a second in 18 of 20. The other two took 6 and 29 seconds, most likely because I had the laptop doing other heavy work and it ran out of memory. I couldn't make it happen again.
- In 3 of the 4 it missed, plain Opus and Sonnet both had the right idea and gambit's first three didn't. That's the next thing to fix.
- Reading a drawing came after this test. I've only tried it with a simulated Pencil and block letters.

The rule is in [tests/RULE.md](tests/RULE.md).

```
python3 -m pytest tests     about 15 seconds
```
