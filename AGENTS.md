# AGENTS.md

How we work is written down once, in the compiler repository: **https://github.com/fsharp-wasm/fsharp-wasm/blob/develop/AGENTS.md**. Read it first; it applies here.

This repository: encryption for the platform, classical and post-quantum. No primitive of our own, ever: algorithms come from the platform (WebCrypto, .NET) or an audited
library; what is ours is how keys are arranged, changed and explained. The planner is pure and tested against brute force; a change to it keeps that test.
