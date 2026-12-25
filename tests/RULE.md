# The test, written 2026-12-25 before any of the code (the third event was added the same hour, still before the code, because the first two only had 14 usable challenges)

**Question:** if you give gambit the gist of a challenge and its file, is the path that really solves it among the first three it shows?

**Challenges:** 20, drawn by `tests/draw.py` (seed 2612) from three public 2026 events that come with files and official solutions: 14 from RazorHack 2026, which keeps the players' files apart from the solutions, and 6 from HI Cyber Con 2026 and WolvCTF 2026. Only kinds where you get a file: crypto, forensics, stego, reversing, network, misc. A challenge without a file is skipped, and one with more than 40 files too. If the AI that reads the solution says a file wasn't meant for the players, it's taken out. Nobody reads them before the test, me included. Everything is built and tuned on other events (Athena, PeCan+, boroCTF, MoeCTF).

**What gambit gets:** the challenge's title and description as the players saw it, and the files they were given. Never the hints, the solution, or the event's name.

**The right path:** another AI reads the official solution and writes down the idea that opens the challenge, in one sentence. This happens once, before gambit has answered.

**Who decides:** two judges from different model families see the right idea and three paths, without knowing where the paths came from. A path counts if following it would lead you to that idea. "Look at the file more closely" doesn't count. Both have to say yes.

**What it's compared with:** the same AIs gambit uses, each asked plainly for its three best paths, with the same title, description, file names and what `file` says about them. The best of them is the one to beat.

**It passes if both hold:**
1. The right path is in the first three at least 14 times out of 20.
2. That's more often than the best plain AI.

It also has to be quick: the first paths, the ones that need no AI, within 1 second of dropping a file in, in at least 18 of 20. This is reported next to the result.

The test runs once. If it fails, that's what the README says.
