module FSharp.Wasm.Crypto.Tests.GateTests

open FSharp.Wasm.Crypto
open Wasmecto

let private any' nodes = Gate.any (List.map Key nodes)
let private all' nodes = Gate.all (List.map Key nodes)

/// A school: people open roles, roles open kinds of data; safeguarding takes the role and a known device.
let private school : Policy =
    Map [ "role:director", any' [ "ana" ]
          "role:bursar", any' [ "ben" ]
          "role:safeguarding", any' [ "cleo" ]
          "app", any' [ "role:director"; "role:bursar"; "role:safeguarding" ]
          "finance", any' [ "role:director"; "role:bursar" ]
          "safeguarding", Gate.any [ Key "role:director"; all' [ "role:safeguarding"; "cleo-laptop" ] ] ]

let private opens who = Policy.reach school (Set.ofList who)

/// Every subset of the roots: what a coalition could open before and may not after must have a new key.
let private leaks (before: Policy) (after: Policy) =
    let rotate = (Plan.make before after).Rotate
    let coalitions = Policy.roots before |> Seq.fold (fun all r -> all @ List.map (Set.add r) all) [ Set.empty ]
    [ for c in coalitions do
        for n in Set.difference (Policy.reach before c) (Policy.reach after c) do
            if after.ContainsKey n && not (rotate.Contains n) then yield c, n ]

/// Small random policies from a linear congruential generator, the same on every runtime.
let private policies (count: int) =
    let mutable seed = 7
    let next n =
        seed <- (seed * 75 + 74) % 65537
        seed % n
    let roots = [ "p"; "q"; "r"; "s" ]
    let gate (below: string list) =
        let pick () = Key below.[next below.Length]
        let flat () = AtLeast(1 + next 2, [ pick (); pick (); pick () ])
        if next 4 = 0 then Gate.any [ pick (); flat () ] else flat ()
    let policy () : Policy =
        [ "a"; "b"; "c"; "d" ] |> List.fold (fun (m: Policy, below) n -> m.Add(n, gate below), below @ [ n ]) (Map.empty, roots) |> fst
    let change (p: Policy) =
        let names = [ "a"; "b"; "c"; "d" ]
        let n = names.[next names.Length]
        if next 5 = 0 then p.Remove n else p.Add(n, gate (roots @ List.takeWhile ((<>) n) names))
    [ for _ in 1 .. count do
        let before = policy ()
        yield before, change (change before) ]

let private tests =
    testList "Gate and Plan" [
        testCase "a role opens its layers and no others" <| fun () ->
            Expect.equal (opens [ "ben" ]) (Set [ "ben"; "role:bursar"; "app"; "finance" ]) "bursar"
            Expect.isFalse ((opens [ "cleo" ]).Contains "safeguarding") "not without the device"
            Expect.isTrue ((opens [ "cleo"; "cleo-laptop" ]).Contains "safeguarding") "with it"

        testCase "mistakes do not open" <| fun () ->
            Expect.isFalse (Gate.opens Set.empty (Gate.all [])) "empty all"
            Expect.isFalse (Gate.opens Set.empty (AtLeast(0, [ Key "x" ]))) "threshold 0"
            Expect.equal (Policy.reach (Map [ "a", Key "b"; "b", Key "a" ]) Set.empty) Set.empty "a ring without a root"

        testCase "why somebody opens something" <| fun () ->
            Expect.equal (Policy.explain school "ben" "finance") (Some [ "role:bursar", Set [ "ben" ]; "finance", Set [ "role:bursar" ] ]) "two layers"
            Expect.equal (Policy.explain school "cleo" "finance") None "not at all"

        testCase "adding a person replaces no key" <| fun () ->
            let plan = Plan.make school (school.Add("role:bursar", any' [ "ben"; "dora" ]))
            Expect.equal (plan.Rotate, plan.Wrap) (Set.empty, Set [ "role:bursar" ]) "one envelope set"

        testCase "removing a person replaces what they opened, and only that" <| fun () ->
            let plan = Plan.make school (school.Add("role:bursar", any' []))
            Expect.equal plan.Rotate (Set [ "role:bursar"; "app"; "finance" ]) "safeguarding stays"

        testCase "a split secret is replaced when its terms change" <| fun () ->
            let strict = school.Add("safeguarding", Gate.any [ Key "role:director"; all' [ "role:safeguarding"; "cleo-laptop"; "role:director" ] ])
            Expect.isTrue ((Plan.make school strict).Rotate.Contains "safeguarding") "no single person lost it, the pair did"

        testCase "no coalition keeps a key it lost (500 random changes)" <| fun () ->
            for before, after in policies 500 do
                Expect.equal (leaks before after) [] (sprintf "%A -> %A" before after)
    ]

let suites = [ tests ]
