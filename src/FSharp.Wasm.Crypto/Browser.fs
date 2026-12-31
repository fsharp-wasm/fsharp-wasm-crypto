// The provider of a JavaScript host: `js/provider.js` puts the functions on `globalThis.fwCrypto` before the module starts.
module FSharp.Wasm.Crypto.Browser

open Fable.Core

[<Import("fwCrypto.random", "global")>]
let private random () : string = nativeOnly

[<Import("fwCrypto.publicKey", "global")>]
let private publicKey (secret: string) : string = nativeOnly

[<Import("fwCrypto.wrap", "global")>]
let private wrap (publicKey: string) (context: string) (secret: string) : string = nativeOnly

[<Import("fwCrypto.unwrap", "global")>]
let private unwrap (secret: string) (context: string) (box: string) : string = nativeOnly

[<Import("fwCrypto.seal", "global")>]
let private seal (secret: string) (context: string) (plain: string) : string = nativeOnly

[<Import("fwCrypto.open", "global")>]
let private unseal (secret: string) (context: string) (box: string) : string = nativeOnly

[<Import("fwCrypto.xor", "global")>]
let private xor (a: string) (b: string) : string = nativeOnly

let provider () : Provider =
    { Random = fun () -> random ()
      Public = fun secret -> publicKey secret
      Wrap = fun key context secret -> wrap key context secret
      Unwrap = fun secret context box -> unwrap secret context box
      Seal = fun secret context plain -> seal secret context plain
      Open = fun secret context box -> unseal secret context box
      Xor = fun a b -> xor a b }
