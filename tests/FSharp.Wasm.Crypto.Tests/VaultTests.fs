/// The same story under .NET with a stand-in for the primitives (it opens exactly with the matching secret and context) and, compiled, with the real ones.
module FSharp.Wasm.Crypto.Tests.VaultTests

open FSharp.Wasm.Crypto
open Wasmecto

let fake () : Provider =
    let mutable made = 0
    let openWith (key: string) (context: string) (box: string) =
        let head = key + "|" + context + "|"
        if box.StartsWith head then box.Substring head.Length else ""
    // secrets are numbers, "xor" keeps the terms that do not cancel
    let xor (a: string) (b: string) =
        let terms (s: string) = s.Split('.') |> Array.filter ((<>) "") |> Set.ofArray
        let x, y = terms a, terms b
        Set.union (Set.difference x y) (Set.difference y x) |> String.concat "."
    { Suite = "fake/1"
      Random = fun () -> made <- made + 1; "r" + string made
      Public = fun secret -> "pub " + secret
      Wrap = fun publicKey context secret -> publicKey.Substring 4 + "|" + context + "|" + secret
      Unwrap = openWith
      Seal = fun secret context plain -> secret + "|" + context + "|+" + plain
      Open = openWith
      Xor = xor
      VerifyKey = fun secret -> "vk " + secret
      Sign = fun secret message -> "vk " + secret + "|" + message
      Verify = fun key message signature -> signature = key + "|" + message }

let private people = [ "ana"; "ben"; "cleo"; "cleo-laptop"; "dora" ]

let private school : Policy =
    Map [ "role:director", Gate.any [ Key "ana" ]
          "role:bursar", Gate.any [ Key "ben"; Key "role:director" ]
          "finance", Gate.any [ Key "role:director"; Key "role:bursar"; Key "dora" ]
          "write:finance", Gate.any [ Key "role:director"; Key "role:bursar" ]
          "safeguarding", Gate.any [ Key "role:director"; Gate.all [ Key "cleo"; Key "cleo-laptop" ] ] ]

let private ok =
    function
    | Ok v -> v
    | Error e -> failwith e

let story (p: Provider) (name: string) =
    let secrets = people |> List.map (fun n -> n, p.Random()) |> Map.ofList
    let joining = secrets |> Map.map (fun _ s -> p.Public s)
    let founded = Vault.found p "role:director" joining school |> ok |> fst
    let anchor = { Signer = founded.Signer; Revision = founded.Revision; Witness = "" }
    let keys (vault: Vault) (who: string list) = Vault.unlock p vault (who |> List.map (fun n -> n, secrets.[n]) |> Map.ofList)
    let book = (Vault.write p founded (keys founded [ "ben" ]) "finance" "till: 40").Value
    let witness = p.Random()
    let pinned = { anchor with Witness = p.VerifyKey witness }
    let without = founded.Policy.Add("role:bursar", Gate.any [ Key "role:director" ])

    testList name [
        testCase "each opens their layers and no others" <| fun () ->
            Expect.equal (Vault.read p anchor founded (keys founded [ "ana" ]) book) (Some "till: 40") "director"
            Expect.equal (Vault.read p anchor founded (keys founded [ "cleo" ]) book) None "not hers"
            Expect.isFalse ((keys founded [ "cleo" ]).ContainsKey "safeguarding") "one share is nothing"
            Expect.isTrue ((keys founded [ "cleo"; "cleo-laptop" ]).ContainsKey "safeguarding") "both"

        testCase "who was removed reads nothing new; who stays reads old and new" <| fun () ->
            let after = Vault.change p (keys founded [ "ana" ]) Map.empty without founded |> ok |> fst
            let entry = (Vault.write p after (keys after [ "ana" ]) "finance" "till: 90").Value
            Expect.equal (Vault.read p anchor after (keys after [ "ana" ]) entry) (Some "till: 90") "new"
            Expect.equal (Vault.read p anchor after (keys after [ "ana" ]) book) (Some "till: 40") "old"
            Expect.equal (Vault.read p anchor after (keys after [ "ben" ]) entry) None "removed"
            Expect.equal (Vault.read p anchor after (keys founded [ "ben" ]) entry) None "nor with the keys he kept"

        testCase "nobody changes what they cannot open" <| fun () ->
            Expect.isTrue (Result.isError (Vault.change p (keys founded [ "ben" ]) Map.empty (school.Add("role:director", Gate.any [ Key "ana"; Key "ben" ])) founded)) "the bursar makes himself director"

        testCase "an envelope moved to another node does not open" <| fun () ->
            let moved = founded.Envelopes |> List.map (fun e -> if e.Node = "finance" then { e with Node = "safeguarding" } else e)
            Expect.isFalse ((keys { founded with Envelopes = moved } [ "ben" ]).ContainsKey "safeguarding") "bound to its place"

        testCase "a reader follows the signing key when it changes, and takes nothing older" <| fun () ->
            let after = Vault.change p (keys founded [ "ana" ]) Map.empty (school.Add("role:director", Gate.any [ Key "ben" ])) founded |> ok |> fst
            Expect.isTrue (after.Signer <> founded.Signer) "the director role has a new secret"
            let seen = Vault.verify p anchor after |> ok
            Expect.equal (seen.Signer, seen.Revision) (after.Signer, 2) "handed over"
            Expect.isTrue (Result.isError (Vault.verify p seen founded)) "rollback"

        testCase "whoever only stores a vault cannot alter it" <| fun () ->
            let swapped = { founded with Nodes = founded.Nodes.Add("ben", { founded.Nodes.["ben"] with Public = p.Public(p.Random()) }) }
            let relabelled = { founded with Envelopes = founded.Envelopes |> List.map (fun e -> { e with Suite = "weak/0" }) }
            let own = Vault.found p "role:director" joining school |> ok |> fst
            for forged in [ swapped; relabelled; own; { founded with Revision = 9 } ] do
                Expect.isTrue (Result.isError (Vault.verify p anchor forged)) "refused"
            Expect.isFalse ((keys relabelled [ "ana" ]).ContainsKey "finance") "an unknown suite does not open"

        testCase "who only reads cannot write" <| fun () ->
            let reader = keys founded [ "dora" ]
            Expect.equal (Vault.read p anchor founded reader book) (Some "till: 40") "reads"
            Expect.isTrue ((Vault.write p founded reader "finance" "till: 0").IsNone) "writes nothing"
            // with the reading key a record can be sealed, but the only signature to put on it is their own
            let forged = { book with Signature = p.Sign secrets.["dora"] "anything" }
            Expect.equal (Vault.read p anchor founded reader forged) None "unsigned"
            Expect.isTrue (Result.isError (Vault.admit p witness founded forged)) "not admitted"

        testCase "a removed member's old keys forge nothing the witness lets through" <| fun () ->
            let stored, seen = Vault.countersign p witness { anchor with Revision = 0 } founded |> ok
            let admitted = Vault.admit p witness stored book |> ok
            let after = Vault.change p (keys stored [ "ana" ]) Map.empty (school.Add("role:director", Gate.any [ Key "ben" ])) stored |> ok |> fst
            let current, seen = Vault.countersign p witness seen after |> ok
            // ana, removed, forks the state she knew; a reader who missed the change holds only the first anchor
            let fork = Vault.change p (keys stored [ "ana" ]) Map.empty (school.Add("role:bursar", Gate.any [ Key "role:director" ])) stored |> ok |> fst
            Expect.isTrue (Result.isOk (Vault.verify p anchor fork)) "without a witness the fork passes"
            Expect.isTrue (Result.isError (Vault.verify p pinned fork)) "with one it does not"
            Expect.isTrue (Result.isError (Vault.countersign p witness seen fork)) "nor will the witness take it"
            Expect.isTrue (Result.isOk (Vault.verify p pinned current)) "the real one does"
            // the same for records signed with the writer key she kept
            let late = (Vault.write p stored (keys stored [ "ana" ]) "finance" "till: 0").Value
            Expect.isTrue (Result.isError (Vault.admit p witness current late)) "the witness refuses replaced keys"
            Expect.equal (Vault.read p pinned current (keys current [ "ben" ]) late) None "and without its signature nobody takes it"
            Expect.equal (Vault.read p pinned current (keys current [ "ben" ]) admitted) (Some "till: 40") "what was admitted stays readable"

        testCase "every layer says how and when it was made" <| fun () ->
            Expect.equal (founded.Nodes.["finance"].Suite, founded.Nodes.["finance"].Since, founded.Nodes.["finance"].Epoch) (p.Suite, 1, 0) "metadata"
    ]

let suites = [ story (fake ()) "Vault" ]
