# FSharp.Wasm.Crypto

Layered key access as data. A policy says which keys open which; the data itself is encrypted once, and the layers are around the keys, so changing who may read something
rewrites envelopes, not records.

```fsharp
let school : Policy =
    Map [ "role:bursar", Gate.any [ Key "ben" ]
          "finance",     Gate.any [ Key "role:director"; Key "role:bursar" ]
          "safeguarding", Gate.any [ Key "role:director"; Gate.all [ Key "role:safeguarding"; Key "cleo-laptop" ] ] ]

Policy.explain school "ben" "finance"   // the unwraps that lead there
Plan.make school changed                // { Rotate; Wrap; Retire }: what the change costs, before anything is touched
```

## State (2026-12-31)

There: gates (either, all, k of n), what a holder opens and why, the change plan. Checked under .NET and as WebAssembly GC, the plan against every coalition of holders over 500
random changes.

**Not there: any encryption.** Next: a provider port (seal, encapsulate, sign) on WebCrypto and .NET, envelopes and epochs on disk, a signed change log, and Teach as the first
consumer. Algorithms planned: AES-256-GCM, X-Wing (X25519 + ML-KEM-768), Ed25519 with ML-DSA-65.

```bash
bash build/test.sh        # FSHARP_WASM_DIR names a checkout of fsharp-wasm; wasm-tools on the PATH
```
