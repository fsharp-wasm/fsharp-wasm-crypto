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

A vault holds the keys of a policy and nothing secret:

```fsharp
let p = Browser.provider ()                                   // import "@fsharp-wasm/crypto" before the module starts
let trusted = Vault.verify p trusted old |> Result.defaultWith failwith        // before using anything stored
let vault, plan = Vault.change p (Vault.unlock p old mine) joining changed old |> Result.defaultWith failwith
let record = Vault.write p vault (Vault.unlock p vault mine) "finance" "till: 40"   // signed by a holder of "write:finance"
let plain = record |> Option.bind (Vault.read p trusted vault (Vault.unlock p vault theirs))
```

A new vault is made with `Vault.found p "role:director" joining policy`; only who holds that admin node changes and signs it. Whoever makes a change must open every node it replaces, so give the administrating role a way into every other role.

Layers can be skipped (give any node a direct way into an inner one) and the keys of an `all` gate are gathered in any order: the layers are a graph, not a stack.

The design, what is decided and what is not: [docs/layers.md](docs/layers.md).

`FSharp.Wasm.Crypto.Accounts` makes the policy from the roles, grants and accounts of `FSharp.Wasm.Accounts` (`Graph.ofAccounts`), so who may read is said once. Accounts itself
still keeps its own keyring; moving it onto the vault is the next step.

## State (2026-12-31)

There: gates (either, all, k of n), what a holder opens and why, the change plan, and the vault: envelopes and epochs with X-Wing (X25519 + ML-KEM-768), AES-256-GCM and
HKDF-SHA-256, every entry and envelope naming its algorithm suite, the vault signed with Ed25519 and ML-DSA-65 together (noble libraries). Checked under .NET with a stand-in
for the primitives, and as WebAssembly GC in Node with the real ones; the plan against every coalition of holders over 500 random changes.

Reading and writing are separate keys. A **witness** (`Vault.countersign`, `Vault.admit`), a key of the storing side that opens nothing, keeps removed members' old keys from
forging state or records.

**Not there:** saving a vault and the witness's state, the server side that calls the witness, password roots, a browser bundle.
`@noble/post-quantum` says of itself that it has not been independently audited. Do not put real records under it yet.

```bash
npm install
bash build/test.sh        # FSHARP_WASM_DIR names a checkout of fsharp-wasm; wasm-tools on the PATH
```
