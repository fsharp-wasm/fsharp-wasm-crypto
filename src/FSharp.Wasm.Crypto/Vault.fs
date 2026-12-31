// The keys of a policy, as they are stored: nothing in a vault is secret.  Every node has a secret per epoch; an envelope is that secret, split
// over the nodes of one way of opening it and wrapped to each.  A change of policy replaces exactly the secrets its `Plan` says.
namespace FSharp.Wasm.Crypto

type Envelope =
    { Node: string
      /// the nodes that together open it, each with its epoch and the box holding its share
      Shares: (string * int * string) list }

type Entry =
    { Epoch: int
      Public: string
      /// the secrets of the earlier epochs, newest first, each sealed under the one after it: who holds today's key reads the past
      History: string list }

type Vault =
    { Policy: Policy
      Nodes: Map<string, Entry>
      Envelopes: Envelope list }

[<RequireQualifiedAccess>]
module Vault =
    let empty : Vault = { Policy = Map.empty; Nodes = Map.empty; Envelopes = [] }

    /// A root (a person, a device) brings its public key; its secret stays with it.
    let enroll (name: string) (publicKey: string) (vault: Vault) : Vault =
        { vault with Nodes = vault.Nodes.Add(name, { Epoch = 0; Public = publicKey; History = [] }) }

    let private at (node: string) (epoch: int) = node + "\n" + string epoch
    let private bound (node: string) (epoch: int) (input: string) (inputEpoch: int) = at node epoch + "\n" + at input inputEpoch

    /// From the secrets a holder has to all the secrets they open.  A secret that does not match the published key is not taken.
    let unlock (p: Provider) (vault: Vault) (held: Map<string, string>) : Map<string, string> =
        let tryOpen (keys: Map<string, string>) (e: Envelope) =
            let entry = vault.Nodes.[e.Node]
            if keys.ContainsKey e.Node || not (e.Shares |> List.forall (fun (input, epoch, _) -> keys.ContainsKey input && vault.Nodes.[input].Epoch = epoch)) then keys
            else
                let parts = e.Shares |> List.map (fun (input, epoch, box) -> p.Unwrap keys.[input] (bound e.Node entry.Epoch input epoch) box)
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

    /// Bring the vault to `after`, with the secrets the person making the change holds (`unlock`).  Refused, and nothing changed, when that takes a key they do not open.
    let change (p: Provider) (held: Map<string, string>) (after: Policy) (vault: Vault) : Result<Vault * Plan, string> =
        let plan = Plan.make vault.Policy after
        let fresh =
            after |> Seq.map (fun (KeyValue(n, _)) -> n)
            |> Seq.filter (fun n -> plan.Rotate.Contains n || not (vault.Nodes.ContainsKey n))
            |> Seq.map (fun n -> n, p.Random())
            |> Map.ofSeq
        let secrets = fresh |> Map.fold (fun (m: Map<string, string>) n s -> m.Add(n, s)) held
        let nodes =
            fresh
            |> Map.fold (fun (nodes: Map<string, Entry>) n secret ->
                let entry =
                    match nodes.TryFind n with
                    | None -> { Epoch = 0; Public = p.Public secret; History = [] }
                    | Some old ->
                        let history = if held.ContainsKey n then p.Seal secret (at n (old.Epoch + 1)) held.[n] :: old.History else old.History
                        { Epoch = old.Epoch + 1; Public = p.Public secret; History = history }
                nodes.Add(n, entry)) vault.Nodes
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
        if not shut.IsEmpty then Error("Changing this takes the key of: " + String.concat ", " shut)
        elif not unknown.IsEmpty then Error("No public key is known of: " + String.concat ", " (List.distinct unknown))
        else
            let envelopes (n: string) =
                [ for term in terms n do
                    let inputs = Set.toList term
                    let shares = split p secrets.[n] inputs.Length
                    yield
                        { Node = n
                          Shares =
                            List.map2 (fun input share ->
                                let epoch = nodes.[input].Epoch
                                input, epoch, p.Wrap nodes.[input].Public (bound n nodes.[n].Epoch input epoch) share) inputs shares } ]
            let kept = vault.Envelopes |> List.filter (fun e -> after.ContainsKey e.Node && not (plan.Wrap.Contains e.Node))
            Ok(
                { Policy = after
                  Nodes = plan.Retire |> Set.fold (fun (m: Map<string, Entry>) n -> m.Remove n) nodes
                  Envelopes = kept @ List.collect envelopes written },
                plan)

    /// Seal for the holders of a node, under its current epoch.
    let seal (p: Provider) (vault: Vault) (keys: Map<string, string>) (node: string) (plain: string) : string option =
        keys.TryFind node
        |> Option.map (fun secret ->
            let epoch = vault.Nodes.[node].Epoch
            string epoch + ":" + p.Seal secret (at node epoch) plain)

    /// Open what `seal` made, at this epoch or an earlier one.
    let read (p: Provider) (vault: Vault) (keys: Map<string, string>) (node: string) (sealedText: string) : string option =
        let cut = sealedText.IndexOf ':'
        match keys.TryFind node with
        | Some current when cut > 0 ->
            let wanted = int (sealedText.Substring(0, cut))
            let rec back (secret: string) (epoch: int) (history: string list) =
                if epoch = wanted then Some secret
                else
                    match history with
                    | older :: rest ->
                        match p.Open secret (at node epoch) older with
                        | "" -> None
                        | found -> back (found.Substring 1) (epoch - 1) rest
                    | [] -> None
            back current vault.Nodes.[node].Epoch vault.Nodes.[node].History
            |> Option.bind (fun secret ->
                match p.Open secret (at node wanted) (sealedText.Substring(cut + 1)) with
                | "" -> None
                | found -> Some(found.Substring 1))
        | _ -> None
