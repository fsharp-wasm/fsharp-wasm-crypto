// Who may open what, as data.  A node is anything that has a key: a person, a device, a role, a kind of data, the application itself.
namespace FSharp.Wasm.Crypto

type Gate =
    /// holds the key of this node
    | Key of string
    /// this many of these: 1 is "either", all of them is "both"; more than 1 means the secret behind the gate is split into shares
    | AtLeast of int * Gate list

/// A node with a gate is opened through it; a node without one is a root, whose key comes from outside (a password, a device).
type Policy = Map<string, Gate>

[<RequireQualifiedAccess>]
module Gate =
    let any (gates: Gate list) = AtLeast(1, gates)
    let all (gates: Gate list) = AtLeast(List.length gates, gates)

    /// An empty gate and a threshold below 1 never open: a mistake must not open anything.
    let rec opens (held: Set<string>) =
        function
        | Key node -> held.Contains node
        | AtLeast(k, gates) -> (gates |> List.filter (opens held) |> List.length) >= max 1 k

    let rec inputs =
        function
        | Key node -> Set.singleton node
        | AtLeast(_, gates) -> gates |> List.fold (fun found g -> Set.union found (inputs g)) Set.empty

    /// The ways of opening it, each the nodes needed together.
    let rec terms (gate: Gate) : Set<Set<string>> =
        match gate with
        | Key node -> Set.singleton (Set.singleton node)
        | AtLeast(k, gates) ->
            let both (a: Set<Set<string>>) (b: Set<Set<string>>) = Set.ofList [ for x in a do for y in b -> Set.union x y ]
            let rec choose (k: int) (from: Set<Set<string>> list) =
                match from with
                | _ when k = 0 -> Set.singleton Set.empty
                | [] -> Set.empty
                | first :: rest -> Set.union (both first (choose (k - 1) rest)) (choose k rest)
            choose (max 1 k) (List.map terms gates)

    /// Does opening it take more than one key at once?
    let rec isShared =
        function
        | Key _ -> false
        | AtLeast(k, gates) -> k > 1 || List.exists isShared gates

[<RequireQualifiedAccess>]
module Policy =
    /// Everything the holder of `held` opens, layer by layer: the node and the nodes whose keys opened it, in an order in which the keys can be unwrapped.
    let layers (policy: Policy) (held: Set<string>) : (string * Set<string>) list =
        let rec peel (opened: Set<string>) acc =
            let next =
                [ for KeyValue(node, gate) in policy do
                    if not (opened.Contains node) && Gate.opens opened gate then
                        yield node, Set.intersect opened (Gate.inputs gate) ]
            if next.IsEmpty then List.rev acc
            else peel (next |> List.fold (fun s (n, _) -> Set.add n s) opened) (List.rev next @ acc)
        peel held []

    /// The keys a holder ends up with, their own included.
    let reach (policy: Policy) (held: Set<string>) : Set<string> =
        layers policy held |> List.fold (fun s (node, _) -> Set.add node s) held

    let roots (policy: Policy) : Set<string> =
        policy |> Seq.fold (fun found (KeyValue(_, gate)) -> Set.union found (Gate.inputs gate)) Set.empty |> Set.filter (policy.ContainsKey >> not)

    /// Why someone opens a node: the unwraps that lead there and no others; None where they do not.
    let explain (policy: Policy) (holder: string) (node: string) : (string * Set<string>) list option =
        let steps = layers policy (Set.singleton holder)
        if node <> holder && not (steps |> List.exists (fst >> (=) node)) then None
        else
            let _, path =
                List.foldBack
                    (fun (n, used) (wanted: Set<string>, path) -> if wanted.Contains n then Set.union wanted used, (n, used) :: path else wanted, path)
                    steps
                    (Set.singleton node, [])
            Some path
