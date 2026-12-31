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

[<Import("fwCrypto.verifyKey", "global")>]
let private verifyKey (secret: string) : string = nativeOnly

[<Import("fwCrypto.sign", "global")>]
let private sign (secret: string) (message: string) : string = nativeOnly

[<Import("fwCrypto.verify", "global")>]
let private verify (key: string) (message: string) (signature: string) : bool = nativeOnly

[<Import("fwCrypto.suite", "global")>]
let private suite () : string = nativeOnly

let provider () : Provider =
    { Suite = suite ()
      Random = fun () -> random ()
      Public = fun secret -> publicKey secret
      Wrap = fun key context secret -> wrap key context secret
      Unwrap = fun secret context box -> unwrap secret context box
      Seal = fun secret context plain -> seal secret context plain
      Open = fun secret context box -> unseal secret context box
      Xor = fun a b -> xor a b
      VerifyKey = fun secret -> verifyKey secret
      Sign = fun secret message -> sign secret message
      Verify = fun key message signature -> verify key message signature }
