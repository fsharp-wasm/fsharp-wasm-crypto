// What a change of policy costs in keys, worked out before anything is touched.  Adding access only hands out envelopes; taking it away replaces keys.
namespace FSharp.Wasm.Crypto

type Plan =
    { /// nodes that get a new key, because somebody who knew the old one may not go on
      Rotate: Set<string>
      /// nodes whose envelopes (the node's key, sealed to its inputs) are written anew
      Wrap: Set<string>
      /// nodes that no longer exist
      Retire: Set<string> }

[<RequireQualifiedAccess>]
module Plan =
    /// `start` and everything whose gate takes from it, directly or through others.
    let private downstream (policy: Policy) (start: Set<string>) =
        let rec grow (set: Set<string>) =
            let more =
                policy |> Seq.fold (fun s (KeyValue(n, g)) -> if Set.intersect set (Gate.inputs g) |> Set.isEmpty then s else Set.add n s) set
            if more.Count = set.Count then set else grow more
        grow start

    let make (before: Policy) (after: Policy) : Plan =
        // what each root alone no longer opens
        let lost =
            Policy.roots before
            |> Seq.fold (fun s root ->
                let held = Set.singleton root
                Set.union s (Set.difference (Policy.reach before held) (Policy.reach after held))) Set.empty
        // what only several together could open: their shares stay in their heads, so a secret that was split is replaced, never split again
        let shared = before |> Seq.choose (fun (KeyValue(n, g)) -> if Gate.isShared g then Some n else None) |> Set.ofSeq
        let split =
            downstream before shared
            |> Set.filter (fun n ->
                before.TryFind n <> after.TryFind n
                || (shared.Contains n && not (Set.intersect lost (Gate.inputs before.[n]) |> Set.isEmpty)))
        let rotate = Set.union lost (downstream before split) |> Set.filter after.ContainsKey
        let wrap =
            after
            |> Seq.choose (fun (KeyValue(n, g)) ->
                if before.TryFind n <> Some g || rotate.Contains n || not (Set.intersect rotate (Gate.inputs g) |> Set.isEmpty) then Some n else None)
            |> Set.ofSeq
        { Rotate = rotate
          Wrap = wrap
          Retire = before |> Seq.choose (fun (KeyValue(n, _)) -> if after.ContainsKey n then None else Some n) |> Set.ofSeq }
