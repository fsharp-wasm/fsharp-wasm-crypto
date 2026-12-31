// The primitives, supplied by the host: none is written here.  Keys and ciphertexts are base64 text.  A "secret" is 32 random bytes: a node's
// whole private side (its X-Wing key pair and its data key are derived from it).  "" from `Unwrap` and `Open`: it does not open.
namespace FSharp.Wasm.Crypto

type Provider =
    { /// names the algorithms; written into everything made with them, so that they can be replaced
      Suite: string
      Random: unit -> string
      /// secret -> public key
      Public: string -> string
      /// public key, context, secret -> box that only the matching secret opens, in that context
      Wrap: string -> string -> string -> string
      /// secret, context, box -> what was wrapped
      Unwrap: string -> string -> string -> string
      /// secret, context, plain -> sealed
      Seal: string -> string -> string -> string
      /// secret, context, sealed -> "+" and the plain text
      Open: string -> string -> string -> string
      Xor: string -> string -> string
      /// secret -> verification key
      VerifyKey: string -> string
      /// secret, message -> signature
      Sign: string -> string -> string
      /// verification key, message, signature
      Verify: string -> string -> string -> bool }
