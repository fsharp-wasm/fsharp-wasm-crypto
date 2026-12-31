// The keys of a policy, as they are stored: nothing in a vault is secret.  Every node has a secret per epoch; an envelope is that secret, split
// over the nodes of one way of opening it and wrapped to each.  A change of policy replaces exactly the secrets its `Plan` says.  Only who holds the
// secret of the vault's admin node changes it, and signs the result: whoever merely stores a vault cannot alter it unnoticed.
//
// Reading and writing are two keys.  What a node "n" seals is signed by its writers, the holders of the node "write:n".
//
// A key somebody held stays in their hands after they are removed.  A witness closes what that leaves open: a key of the storing side's own, which opens
// nothing, countersigns only what extends the state it last accepted.  Forging then takes a removed member and the witness together.
namespace FSharp.Wasm.Crypto

type Envelope =
    { Node: string
      Suite: string
      /// the nodes that together open it, each with its epoch and the box holding its share
      Shares: (string * int * string) list }

type Entry =
    { Epoch: int
      Suite: string
      /// the revision of the vault that made this epoch
      Since: int
      Public: string
      /// the secrets of the earlier epochs, newest first, each sealed under the one after it: who holds today's key reads the past
      History: string list
      /// the verification key of each epoch, newest first
      Verify: string list }

/// The signing key passes on when the admin node gets a new secret: signed by the key before.
type Handover =
    { Revision: int
      Next: string
      Signature: string }

type Vault =
    { Admin: string
      Revision: int
      Policy: Policy
      Nodes: Map<string, Entry>
      Envelopes: Envelope list
      Trail: Handover list
      /// verifies `Signature`
      Signer: string
      Signature: string
      /// the witness's countersignature, "" none
      Witness: string }

/// What a node sealed, signed by one of its writers.
type Record =
    { Node: string
      Epoch: int
      WriterEpoch: int
      Sealed: string
      Signature: string
      Witness: string }

/// What a reader remembers between two looks at a vault; the first one comes from somebody they trust, not from the store.
type Trusted =
    { Signer: string
      Revision: int
      /// the witness's verification key; "" where there is none, and then a removed member's old keys still sign
      Witness: string }

[<RequireQualifiedAccess>]
module Vault =
    /// The node whose holders write what `node` seals.
    let writers (node: string) = "write:" + node
    let private at (node: string) (epoch: int) = node + "\n" + string epoch
    let private bound (suite: string) (node: string) (epoch: int) (input: string) (inputEpoch: int) =
        suite + "\n" + at node epoch + "\n" + at input inputEpoch

    // what is signed: every part with its length in front, so that no two vaults read the same
    let private framed (parts: string list) = parts |> List.map (fun s -> string s.Length + ":" + s) |> String.concat ""
    let rec private gate =
        function
        | Key node -> framed [ "key"; node ]
        | AtLeast(k, gates) -> framed (string k :: List.map gate gates)
    let private handover (revision: int) (next: string) = framed [ "handover"; string revision; next ]
    let private content (v: Vault) =
        framed
            [ v.Admin; string v.Revision; v.Signer
              framed [ for KeyValue(n, g) in v.Policy -> framed [ n; gate g ] ]
              framed [ for KeyValue(n, e) in v.Nodes -> framed (n :: string e.Epoch :: e.Suite :: string e.Since :: e.Public :: framed e.History :: e.Verify) ]
              framed
                  [ for e in v.Envelopes ->
                        framed (e.Node :: e.Suite :: [ for input, epoch, box in e.Shares -> framed [ input; string epoch; box ] ]) ]
              framed [ for h in v.Trail -> framed [ string h.Revision; h.Next; h.Signature ] ] ]

    let private countersigned (v: Vault) = framed [ "vault"; content v; v.Signature ]
    let private signedBy (r: Record) = framed [ r.Node; string r.Epoch; string r.WriterEpoch; r.Sealed ]
    let private witnessed (r: Record) = framed [ "record"; signedBy r; r.Signature ]

    /// Is this vault the work of the signer one trusts, or of one it handed over to, and not older than what was seen?  Call before using a stored vault.
    let verify (p: Provider) (trusted: Trusted) (vault: Vault) : Result<Trusted, string> =
        let signer =
            vault.Trail
            |> List.fold (fun key h -> if p.Verify key (handover h.Revision h.Next) h.Signature then h.Next else key) trusted.Signer
        if vault.Revision < trusted.Revision then Error "This vault is older than one already seen."
        elif signer <> vault.Signer || not (p.Verify signer (content vault) vault.Signature) then Error "This vault is not signed by a key one trusts."
        elif trusted.Witness <> "" && not (p.Verify trusted.Witness (countersigned vault) vault.Witness) then Error "The witness has not seen this vault."
        else Ok { trusted with Signer = signer; Revision = vault.Revision }

    /// The witness accepts a newer vault: it must follow from the one it accepted last (`seen`).
    let countersign (p: Provider) (secret: string) (seen: Trusted) (vault: Vault) : Result<Vault * Trusted, string> =
        if vault.Revision <= seen.Revision then Error "This is not newer than what was accepted."
        else
            verify p { seen with Witness = "" } vault
            |> Result.map (fun next -> { vault with Witness = p.Sign secret (countersigned vault) }, { next with Witness = seen.Witness })

    /// From the secrets a holder has to all the secrets they open.  A secret that does not match the published key is not taken.
    let unlock (p: Provider) (vault: Vault) (held: Map<string, string>) : Map<string, string> =
        let tryOpen (keys: Map<string, string>) (e: Envelope) =
            let entry = vault.Nodes.[e.Node]
            if keys.ContainsKey e.Node || e.Suite <> p.Suite || not (e.Shares |> List.forall (fun (input, epoch, _) -> keys.ContainsKey input && vault.Nodes.[input].Epoch = epoch)) then keys
            else
                let parts = e.Shares |> List.map (fun (input, epoch, box) -> p.Unwrap keys.[input] (bound e.Suite e.Node entry.Epoch input epoch) box)
                if List.contains "" parts then keys
                else
                    let secret = List.reduce p.Xor parts
                    if p.Public secret = entry.Public then keys.Add(e.Node, secret) else keys
        let rec peel (keys: Map<string, string>) =
            let next = vault.Envelopes |> List.fold tryOpen keys
            if next.Count = keys.Count then keys else peel next
        peel held

    let private split (p: Provider) (secret: string) (count: int) : string list =
        let pads = List.init (count - 1) (fun _ -> p.Random())
        List.fold p.Xor secret pads :: pads

    let private apply (p: Provider) (held: Map<string, string>) (joining: Map<string, string>) (after: Policy) (vault: Vault) =
        let plan = Plan.make vault.Policy after
        let revision = vault.Revision + 1
        let fresh =
            after |> Seq.map (fun (KeyValue(n, _)) -> n)
            |> Seq.filter (fun n -> plan.Rotate.Contains n || not (vault.Nodes.ContainsKey n))
            |> Seq.map (fun n -> n, p.Random())
            |> Map.ofSeq
        let secrets = fresh |> Map.fold (fun (m: Map<string, string>) n s -> m.Add(n, s)) held
        let joined =
            joining
            |> Map.fold (fun (nodes: Map<string, Entry>) n key ->
                nodes.Add(n, { Epoch = 0; Suite = p.Suite; Since = revision; Public = key; History = []; Verify = [] })) vault.Nodes
        let nodes =
            fresh
            |> Map.fold (fun (nodes: Map<string, Entry>) n secret ->
                let epoch, history, verifiers =
                    match nodes.TryFind n with
                    | None -> 0, [], []
                    | Some old ->
                        old.Epoch + 1,
                        (if held.ContainsKey n then p.Seal secret (at n (old.Epoch + 1)) held.[n] :: old.History else old.History),
                        old.Verify
                nodes.Add(
                    n,
                    { Epoch = epoch; Suite = p.Suite; Since = revision; Public = p.Public secret; History = history; Verify = p.VerifyKey secret :: verifiers }))
                joined
        let terms (node: string) = Gate.terms after.[node]
        let written = plan.Wrap |> Set.toList
        let shut =
            [ for n in written do
                if not (secrets.ContainsKey n) || (plan.Rotate.Contains n && not (held.ContainsKey n)) then yield n ]
        let unknown =
            [ for n in written do
                for term in terms n do
                    for input in term do
                        if not (nodes.ContainsKey input) then yield input ]
        if not (after.ContainsKey vault.Admin) then Error("The vault needs its admin node: " + vault.Admin)
        elif not shut.IsEmpty then Error("Changing this takes the key of: " + String.concat ", " shut)
        elif not unknown.IsEmpty then Error("No public key is known of: " + String.concat ", " (List.distinct unknown))
        else
            let envelopes (n: string) =
                [ for term in terms n do
                    let inputs = Set.toList term
                    let shares = split p secrets.[n] inputs.Length
                    yield
                        { Node = n
                          Suite = p.Suite
                          Shares =
                            List.map2 (fun input share ->
                                let epoch = nodes.[input].Epoch
                                input, epoch, p.Wrap nodes.[input].Public (bound p.Suite n nodes.[n].Epoch input epoch) share) inputs shares } ]
            let kept = vault.Envelopes |> List.filter (fun e -> after.ContainsKey e.Node && not (plan.Wrap.Contains e.Node))
            let signing = secrets.[vault.Admin]
            let signer = p.VerifyKey signing
            let trail =
                if vault.Signer = "" || vault.Signer = signer then vault.Trail
                else
                    vault.Trail
                    @ [ { Revision = revision; Next = signer; Signature = p.Sign held.[vault.Admin] (handover revision signer) } ]
            let next =
                { vault with
                    Revision = revision
                    Policy = after
                    Nodes = plan.Retire |> Set.fold (fun (m: Map<string, Entry>) n -> m.Remove n) nodes
                    Envelopes = kept @ List.collect envelopes written
                    Trail = trail
                    Signer = signer
                    Witness = "" }
            Ok({ next with Signature = p.Sign signing (content next) }, plan)

    /// A new vault.  `joining` are the public keys of the roots (people, devices): their secrets stay with them.
    let found (p: Provider) (admin: string) (joining: Map<string, string>) (policy: Policy) : Result<Vault * Plan, string> =
        { Admin = admin; Revision = 0; Policy = Map.empty; Nodes = Map.empty; Envelopes = []; Trail = []; Signer = ""; Signature = ""; Witness = "" }
        |> apply p Map.empty joining policy

    /// Bring a verified vault to `after`, with the secrets the person making the change holds (`unlock`).  Refused, and nothing changed, when they
    /// do not hold the admin node or a key the change replaces.
    let change (p: Provider) (held: Map<string, string>) (joining: Map<string, string>) (after: Policy) (vault: Vault) : Result<Vault * Plan, string> =
        match held.TryFind vault.Admin with
        | Some secret when p.VerifyKey secret = vault.Signer -> apply p held joining after vault
        | _ -> Error("Only who holds " + vault.Admin + " changes this vault.")

    /// Seal for the readers of a node and sign as one of its writers; None without both keys of the current epoch.
    let write (p: Provider) (vault: Vault) (keys: Map<string, string>) (node: string) (plain: string) : Record option =
        match keys.TryFind node, keys.TryFind(writers node), vault.Nodes.TryFind(writers node) with
        | Some secret, Some signing, Some writer when List.tryHead writer.Verify = Some(p.VerifyKey signing) ->
            let epoch = vault.Nodes.[node].Epoch
            let record =
                { Node = node; Epoch = epoch; WriterEpoch = writer.Epoch; Sealed = p.Seal secret (at node epoch) plain; Signature = ""; Witness = "" }
            Some { record with Signature = p.Sign signing (signedBy record) }
        | _ -> None

    /// Was it signed by somebody who wrote for this node at the epoch it names?
    let private authentic (p: Provider) (vault: Vault) (r: Record) =
        vault.Nodes.TryFind(writers r.Node)
        |> Option.bind (fun writer -> List.tryItem (writer.Epoch - r.WriterEpoch) writer.Verify)
        |> Option.exists (fun key -> p.Verify key (signedBy r) r.Signature)

    /// The witness accepts a record: written now, with the keys of now.
    let admit (p: Provider) (secret: string) (vault: Vault) (r: Record) : Result<Record, string> =
        let current (node: string) (epoch: int) = vault.Nodes.TryFind node |> Option.exists (fun e -> e.Epoch = epoch)
        if not (current r.Node r.Epoch && current (writers r.Node) r.WriterEpoch) then Error "Written with keys that have been replaced."
        elif not (authentic p vault r) then Error "Not signed by a writer of this node."
        else Ok { r with Witness = p.Sign secret (witnessed r) }

    /// Open a record of this epoch or an earlier one, if a writer signed it and, where one is trusted, the witness admitted it.
    let read (p: Provider) (trusted: Trusted) (vault: Vault) (keys: Map<string, string>) (r: Record) : string option =
        let admitted () = trusted.Witness = "" || p.Verify trusted.Witness (witnessed r) r.Witness
        match keys.TryFind r.Node with
        | Some current when authentic p vault r && admitted () ->
            let rec back (secret: string) (epoch: int) (history: string list) =
                if epoch = r.Epoch then Some secret
                else
                    match history with
                    | older :: rest ->
                        match p.Open secret (at r.Node epoch) older with
                        | "" -> None
                        | found -> back (found.Substring 1) (epoch - 1) rest
                    | [] -> None
            back current vault.Nodes.[r.Node].Epoch vault.Nodes.[r.Node].History
            |> Option.bind (fun secret ->
                match p.Open secret (at r.Node r.Epoch) r.Sealed with
                | "" -> None
                | found -> Some(found.Substring 1))
        | _ -> None
