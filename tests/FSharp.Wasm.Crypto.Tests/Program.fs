module FSharp.Wasm.Crypto.Tests.Program

[<EntryPoint>]
let main _ = if Wasmecto.Runner.runAll (fun line -> printfn "%s" line) (GateTests.suites @ VaultTests.suites @ AccountsTests.suites) = 0 then 0 else 1
