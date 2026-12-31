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
    { Random = fun () -> made <- made + 1; "r" + string made
      Public = fun secret -> "pub " + secret
      Wrap = fun publicKey context secret -> publicKey.Substring 4 + "|" + context + "|" + secret
      Unwrap = openWith
      Seal = fun secret context plain -> secret + "|" + context + "|+" + plain
      Open = openWith
      Xor = xor }

let private people = [ "ana"; "ben"; "cleo"; "cleo-laptop" ]

let private school : Policy =
    Map [ "role:director", Gate.any [ Key "ana" ]
          "role:bursar", Gate.any [ Key "ben"; Key "role:director" ]
          "finance", Gate.any [ Key "role:director"; Key "role:bursar" ]
          "safeguarding", Gate.any [ Key "role:director"; Gate.all [ Key "cleo"; Key "cleo-laptop" ] ] ]

let private ok =
    function
    | Ok v -> v
    | Error e -> failwith e

let story (p: Provider) (name: string) =
    let secrets = people |> List.map (fun n -> n, p.Random()) |> Map.ofList
    let founded =
        secrets |> Map.fold (fun v n s -> Vault.enroll n (p.Public s) v) Vault.empty
        |> Vault.change p Map.empty school |> ok |> fst
    let keys (vault: Vault) (who: string list) = Vault.unlock p vault (who |> List.map (fun n -> n, secrets.[n]) |> Map.ofList)
    let book = (Vault.seal p founded (keys founded [ "ben" ]) "finance" "till: 40").Value
    let without = founded.Policy.Add("role:bursar", Gate.any [ Key "role:director" ])

    testList name [
        testCase "each opens their layers and no others" <| fun () ->
            Expect.equal (Vault.read p founded (keys founded [ "ana" ]) "finance" book) (Some "till: 40") "director"
            Expect.equal (Vault.read p founded (keys founded [ "cleo" ]) "finance" book) None "not hers"
            Expect.isFalse ((keys founded [ "cleo" ]).ContainsKey "safeguarding") "one share is nothing"
            Expect.isTrue ((keys founded [ "cleo"; "cleo-laptop" ]).ContainsKey "safeguarding") "both"

        testCase "who was removed reads nothing new; who stays reads old and new" <| fun () ->
            let after = Vault.change p (keys founded [ "ana" ]) without founded |> ok |> fst
            let entry = (Vault.seal p after (keys after [ "ana" ]) "finance" "till: 90").Value
            Expect.equal (Vault.read p after (keys after [ "ana" ]) "finance" entry) (Some "till: 90") "new"
            Expect.equal (Vault.read p after (keys after [ "ana" ]) "finance" book) (Some "till: 40") "old"
            Expect.equal (Vault.read p after (keys after [ "ben" ]) "finance" entry) None "removed"
            Expect.equal (Vault.read p after (keys founded [ "ben" ]) "finance" entry) None "nor with the keys he kept"

        testCase "nobody changes what they cannot open" <| fun () ->
            Expect.isTrue (Result.isError (Vault.change p (keys founded [ "ben" ]) (school.Add("role:director", Gate.any [ Key "ana"; Key "ben" ])) founded)) "the bursar makes himself director"

        testCase "an envelope moved to another node does not open" <| fun () ->
            let moved = founded.Envelopes |> List.map (fun e -> if e.Node = "finance" then { e with Node = "safeguarding" } else e)
            Expect.isFalse ((keys { founded with Envelopes = moved } [ "ben" ]).ContainsKey "safeguarding") "bound to its place"
    ]

let suites = [ story (fake ()) "Vault" ]
