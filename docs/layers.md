# Layered keys (2026-12-31)

## The idea: the layers are around the keys

Data is sealed once. What has layers is the way to its key: every node (a person, a device, a role, a kind of data, the application) has a secret, and an envelope is one
node's secret wrapped to the public key of another. A password opens the first secret, each opened secret the next.

It is a **graph, not a stack**:

- **Skipping layers:** give any node a direct way into an inner one (`Gate.any [ Key "role:bursar"; Key "ben" ]`). The path through the role stays; the shortcut is one more
  envelope. A shortcut is also a second way that has to be removed when access is taken away; `Policy.explain` shows the path somebody has.
- **Mixing:** an `all` or k-of-n gate takes its keys in any order; the shares are combined by XOR.
- **Not offered:** removing encryption layers from one ciphertext in an arbitrary order. That needs commutative encryption, for which we know no practical post-quantum,
  authenticated scheme.

## Changing layers

Describe the policy wanted; `Plan.make` says which secrets are replaced before anything is touched. Adding access writes envelopes. Removing it replaces every secret somebody
loses, alone or together with others; a split secret is replaced, never split again. Old secrets are sealed under new ones, so who holds today's key reads the past.
Whoever makes a change must open every node it replaces.

Not undone by any of this: what somebody has already read or copied.

## How it fits the platform's auth

| Library | Answers | Holds keys of data |
| --- | --- | --- |
| `FSharp.Wasm.Auth` | who is asking (OAuth, OpenID Connect, tokens, gate) | no |
| `FSharp.Wasm.Accounts` (core) | local accounts, roles, grants, sealed sync | yes: its own keyring |
| `FSharp.Wasm.Crypto` | who can open what, and what a change costs | yes: the vault |

`FSharp.Wasm.Crypto.Accounts.Graph.ofAccounts` already makes the policy from the roles, grants and accounts of `FSharp.Wasm.Accounts`.

## Signatures and metadata

Every entry says its algorithm suite, epoch and the vault revision that made it; every envelope says its suite, which is also bound into what it seals. The vault is signed
(Ed25519 and ML-DSA-65, both must hold) with a key derived from the secret of its admin node. When that secret is replaced, the old key signs the handover to the new one. A
reader pins the first key, obtained from somebody they trust, and the last revision seen (`Vault.verify`).

## Reading is not writing

What a node `n` seals is signed with the secret of `write:n`, a node with its own gate. Readers check the signature against the verification key published for that epoch.
The signature says "a writer of n", not which person.

## The witness

Whoever held a key keeps it. A removed member could therefore sign a fork of an old vault, or a record dated into an old epoch. The witness is a key on the storing side:
it countersigns a vault only if it extends the last one it accepted, and a record only if it is written with current keys. A reader who pins the witness's verification key
refuses everything else. It can decrypt nothing.

- Forging takes a removed member **and** the witness key together. Without a witness, neither forgery is prevented.
- A record written offline before its key was replaced is refused and has to be written again.
- A witness does not give freshness: the store can still show a new reader an old, genuine state.
- Public keys of people joining must be checked by the admin before they are signed in.

## Key length

Every secret is 32 bytes (256 bits), the strength of AES-256, which a quantum search reduces to about 128 bits; that is considered sufficient. A longer secret would not
raise the limit: the public-key parameters do (ML-KEM-768 and ML-DSA-65 are NIST category 3). A category 5 suite (ML-KEM-1024, ML-DSA-87) would be a new suite identifier.
None is built, and the provider handles one suite at a time, so moving stored vaults to another one is not built either.

## Decided (2026-12-31)

- **Where a root secret comes from without a passkey or device key:** by default the backend stores it sealed under the person's passphrase. A key the server holds itself
  is a deliberate exception per data area: the server is then a node of the graph, and `Policy.explain` shows that it reads. Neither is built.

## Sizes (measured 2026-12-31)

A node secret is 32 bytes, always; unlocking does not grow it, each envelope yields the next secret. A public key is 1216 bytes, the box of one share 1180 (1576 in base64); a verification key is 1984 bytes, a signature 3373.
A vault grows with the number of shares: a k-of-n gate needs k × C(n, k) of them, so keep n small (5 of 10 is 1260 boxes). An unwrap takes 2.3 ms in Node 22 on a
4-core cloud container; phones are not measured.

## Not decided

- **Moving `FSharp.Wasm.Accounts` from its keyring onto the vault.** It changes how accounts store their keys. The maintainer has not decided.

## Missing before real records

Saving a vault and the witness's state, the server side that calls the witness, password roots, a browser bundle, and an independent review;
`@noble/post-quantum` states that it has not been audited.
