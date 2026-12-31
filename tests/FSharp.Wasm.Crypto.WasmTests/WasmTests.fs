module FSharp.Wasm.Crypto.Tests.WasmTestsMain

open Wasmecto.Runner

do register FSharp.Wasm.Crypto.Tests.GateTests.suites

let wasmecto_run () : int = runRegistered ()
