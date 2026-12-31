module FSharp.Wasm.Crypto.Tests.WasmTestsMain

open Wasmecto.Runner

open FSharp.Wasm.Crypto

// registered when the host asks, not at start: the real primitives are the host's
let wasmecto_run () : int =
    register (Tests.GateTests.suites @ Tests.VaultTests.suites @ Tests.AccountsTests.suites @ [ Tests.VaultTests.story (Browser.provider ()) "Vault, X-Wing and AES-256-GCM" ])
    runRegistered ()
