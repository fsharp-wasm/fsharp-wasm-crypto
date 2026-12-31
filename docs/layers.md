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

## Decided (2026-12-31)

- **Where a root secret comes from without a passkey or device key:** by default the backend stores it sealed under the person's passphrase. A key the server holds itself
  is a deliberate exception per data area: the server is then a node of the graph, and `Policy.explain` shows that it reads. Neither is built.

## Sizes (measured 2026-12-31)

A node secret is 32 bytes, always; unlocking does not grow it, each envelope yields the next secret. A public key is 1216 bytes, the box of one share 1180 (1576 in base64).
A vault grows with the number of shares: a k-of-n gate needs k × C(n, k) of them, so keep n small (5 of 10 is 1260 boxes). An unwrap takes 2.3 ms in Node 22 on a
4-core cloud container; phones are not measured.

## Not decided

- **Moving `FSharp.Wasm.Accounts` from its keyring onto the vault.** It changes how accounts store their keys. The maintainer has not decided.

## Missing before real records

Metadata on entries and envelopes (at least the algorithm suite, so that it can be changed), signatures (whoever stores an unsigned vault can swap a public key and be given the next secret), saving a vault, password roots, a browser bundle, and an independent
review; `@noble/post-quantum` states that it has not been audited.
