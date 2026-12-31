// The accounts of FSharp.Wasm.Accounts as a key policy: its roles, its kinds of data and its grants are the graph, so there is one source of who may read.
module FSharp.Wasm.Crypto.Accounts.Graph

open FSharp.Wasm.Accounts
open FSharp.Wasm.Crypto

let user (login: string) = "user:" + login
let role (key: string) = "role:" + key
let data (key: string) = "data:" + key
[<Literal>]
let App = "app"

/// Accounts open their role, roles open what they are granted to read and the writer keys of what they may write, every role opens the application.  A role that manages opens every other
/// role, as whoever changes the graph must hold what the change replaces.  A disabled account opens nothing.
let ofAccounts (p: Policy<'r, 'c>) (accounts: Account<'r> list) : FSharp.Wasm.Crypto.Policy =
    let roles = Policy.roles p
    let keyOf r = Key(role (Policy.key p r))
    let holders r =
        [ for a in accounts do
            if a.Role = r && not a.Disabled then yield Key(user a.Login)
          for m in roles do
            if m <> r && p.Manages m then yield keyOf m ]
    Map [ for r in roles do
            yield role (Policy.key p r), Gate.any (holders r)
          for c in Policy.compartments p do
            let node = data (Policy.compartment p c)
            let granted (may: Right -> bool) = Gate.any [ for r in roles do if may (p.Grant r c) then yield keyOf r ]
            yield node, granted ((<>) Right.Hidden)
            yield Vault.writers node, granted ((=) Right.Write)
          yield App, Gate.any (List.map keyOf roles) ]
