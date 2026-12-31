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

## Not decided

- **Moving `FSharp.Wasm.Accounts` from its keyring onto the vault.** It changes how accounts store their keys. The maintainer has not decided.
- **The root secret of a sign-in without a password.** An OAuth or OpenID Connect identity proves who somebody is; it yields no secret to decrypt with. Candidates: a key
  kept on the device, or a passkey with the WebAuthn PRF extension. Neither is built or tried.

## Missing before real records

Signatures (whoever stores an unsigned vault can swap a public key and be given the next secret), saving a vault, password roots, a browser bundle, and an independent
review; `@noble/post-quantum` states that it has not been audited.
