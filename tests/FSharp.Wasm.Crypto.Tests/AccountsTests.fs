module FSharp.Wasm.Crypto.Tests.AccountsTests

open FSharp.Wasm.Accounts
open FSharp.Wasm.Crypto
open FSharp.Wasm.Crypto.Accounts
open Wasmecto

type private Role =
    | Director
    | Bursar
    | Teacher

type private Data =
    | School
    | Finance

let private policy : Policy<Role, Data> =
    { Scope = "teach"; Noun = "school"
      Roles = [ Director, "director", "Director"; Bursar, "bursar", "Bursar"; Teacher, "teacher", "Teacher" ]
      Compartments = [ School, "school"; Finance, "finance" ]
      Grant = fun role data -> if role = Director || data = School then Right.Write elif role = Bursar then Right.Read else Right.Hidden
      Manages = (fun role -> role = Director)
      Newcomer = Teacher
      Shortest = 10 }

let private account login role =
    { Login = login; Name = login; Role = role; Link = ""; Disabled = false; Temporary = false; Version = 1; Verifier = ""; Keyring = "" }

let private staff = [ account "ana" Director; account "ben" Bursar; account "cleo" Teacher ]

let private tests =
    testList "Accounts as a graph" [
        testCase "each account reaches what its role is granted" <| fun () ->
            let opens login = Policy.reach (Graph.ofAccounts policy staff) (Set [ Graph.user login ]) |> Set.filter (fun n -> n.StartsWith "data:")
            Expect.equal (opens "ana", opens "ben", opens "cleo") (Set [ "data:finance"; "data:school" ], Set [ "data:finance"; "data:school" ], Set [ "data:school" ]) "as Grant says"

        testCase "who only reads holds no writer key" <| fun () ->
            let keys = Policy.reach (Graph.ofAccounts policy staff) (Set [ Graph.user "ben" ])
            Expect.equal (keys.Contains "data:finance", keys.Contains(Vault.writers "data:finance")) (true, false) "bursar reads finance"

        testCase "disabling an account names the keys to replace" <| fun () ->
            let disabled = staff |> List.map (fun a -> if a.Login = "ben" then { a with Disabled = true } else a)
            let plan = Plan.make (Graph.ofAccounts policy staff) (Graph.ofAccounts policy disabled)
            Expect.equal plan.Rotate (Set [ "role:bursar"; "data:finance"; "data:school"; "write:data:school"; "app" ]) "all they could open"
    ]

let suites = [ tests ]
