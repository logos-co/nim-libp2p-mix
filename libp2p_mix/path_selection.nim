# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Path selection: the request Mix makes for each packet, and the selector that
## answers it. A selector is described hop by hop, from the initiator outward.
## Each hop is a fresh draw for every path or a set of candidates retained for
## as long as the selector is used.

import std/sets
import results
import libp2p/[peerid, multiaddress]
import libp2p/crypto/secp
import libp2p/crypto/rng
import ./[mix_node, multiaddr, serialization, curve25519, pool]

type
  PathPurpose* {.pure.} = enum
    Forward
    Surb
    Cover

  PathRequest* = object
    ## What Mix asks of a selector for one packet. The selector fills every
    ## position the endpoint does not take.
    purpose*: PathPurpose
      ## Forward and cover paths start at the initiator; a SURB path ends there.
    endpoint*: Opt[MixPubInfo]
      ## Fixed final hop: the destination as exit, or this node on a reply or
      ## cover path. It need not belong to the relay pool.
    excluded*: HashSet[PeerId] ## Identities never used as a relay on this path.
    excludedFirstHop*: HashSet[PeerId]
      ## Identities not used as the first hop, the one the initiator dials.

  MixPath* = seq[MixHop]
    ## Each node carries its address already encoded for the Sphinx header.

  PathSelectionErrorKind* {.pure.} = enum
    PoolShortage ## Not enough usable nodes to fill a position.
    InvalidRequest ## A malformed request, or one this selector cannot serve.
    InvalidSelector
      ## Missing selector, pool or CSPRNG, an unsupported length, or a result
      ## that breaks the request.

  PathSelectionError* = object
    kind*: PathSelectionErrorKind
    message*: string

  HopKind {.pure.} = enum
    Random
    Sampled
    Explicit

  HopDescription* = object
    ## Describes one relay hop, counted from the initiator outward. Build it
    ## with randomHop, randomHopFrom, sampledHop, sampledHopFrom or explicitHop.
    kind: HopKind
    count: int
    candidates: seq[PeerId]
    sampleFrom: Opt[seq[PeerId]]
      ## Identities a fresh draw or a sampled set is drawn from; none draws
      ## from the pool.
    excluded: seq[PeerId]

  HopState = object
    candidates: Opt[seq[PeerId]]
      ## Retained set for this hop; none draws afresh for every path.
    source: Opt[seq[PeerId]]
      ## Identities a fresh draw is limited to; none draws from the
      ## selector's own list, or from the pool when it has none.
    excluded: HashSet[PeerId] ## Never used at this hop.

  PathSelector* = ref object of RootObj
    ## Selects the relays of a path. Hops are ordered from the initiator
    ## outward and stay as configured for as long as the selector is used.
    ## Relay positions beyond the described hops are fresh draws.
    pool: MixNodePool
      ## Shared pool reference, not a copy. The selector reads current node
      ## data without modifying the pool.
    rng: Rng
    pathLen: int
    hops: seq[HopState]
    sampleFrom: Opt[seq[PeerId]]
      ## Identities every fresh draw without a list of its own is limited to;
      ## none draws from the pool.

func nodePool*(selector: PathSelector): MixNodePool =
  ## The pool the selector reads. It cannot be replaced.
  selector.pool

proc bindPool*(selector: PathSelector, nodePool: MixNodePool) =
  ## For a type derived from PathSelector, which cannot be created through
  ## PathSelector.new: set its pool once. A selector that has a pool keeps it.
  if selector.pool.isNil:
    selector.pool = nodePool

func poolShortage(message: string): PathSelectionError =
  PathSelectionError(kind: PathSelectionErrorKind.PoolShortage, message: message)

func invalidRequest(message: string): PathSelectionError =
  PathSelectionError(kind: PathSelectionErrorKind.InvalidRequest, message: message)

func invalidSelector(message: string): PathSelectionError =
  PathSelectionError(kind: PathSelectionErrorKind.InvalidSelector, message: message)

func `$`*(error: PathSelectionError): string =
  error.message

func validatePathLength*(pathLength: int): Result[void, string] =
  if pathLength < MinPathLength or pathLength > MaxPathLength:
    return err("unsupported path length")
  ok()

func relayCount(request: PathRequest, pathLength: int): int =
  ## Positions the selector fills: all of them, or all but the endpoint.
  if request.endpoint.isSome:
    pathLength - 1
  else:
    pathLength

func isExcluded(request: PathRequest, peerId: PeerId, position: int): bool =
  ## Whether the request forbids this identity at a zero-based relay position.
  peerId in request.excluded or (position == 0 and peerId in request.excludedFirstHop)

proc hasRoutingInfo(info: MixPubInfo): bool =
  info.mixPubKey != default(FieldElement) and
    multiAddrToBytes(info.peerId, info.multiAddr).isOk

proc validatePathRequest(
    request: PathRequest, pathLength: int
): Result[void, PathSelectionError] =
  ## Validate before selecting any nodes. This checks request structure and
  ## the endpoint's encoding requirements against the selector-provided
  ## length, not liveness or reputation eligibility.
  validatePathLength(pathLength).isOkOr:
    return err(invalidSelector(error))

  if request.endpoint.isNone:
    # Reply and cover paths always end at the node that builds them.
    if request.purpose != PathPurpose.Forward:
      return err(invalidRequest("reply and cover paths need an endpoint"))
    return ok()
  let endpoint = request.endpoint.get()
  if not hasRoutingInfo(endpoint):
    return err(invalidRequest("unusable endpoint"))
  if endpoint.peerId in request.excluded:
    return err(invalidRequest("endpoint is excluded"))
  ok()

func distinctIds(ids: openArray[PeerId]): seq[PeerId] =
  ## Keep the first occurrence of each identity so repeats add no weight.
  var seen: HashSet[PeerId]
  for peerId in ids:
    if not seen.containsOrIncl(peerId):
      result.add(peerId)

proc placeEndpoint(
    request: PathRequest, pathLength: int
): Result[tuple[path: MixPath, reservedIds: HashSet[PeerId]], PathSelectionError] =
  ## The request has already been validated by selectPath.
  ## Start a path of the selector's length with the endpoint, if any, encoded
  ## in the last position and its identity reserved before any sampling.
  var
    path = newSeq[MixHop](pathLength)
    reservedIds: HashSet[PeerId]
  if request.endpoint.isSome:
    let endpoint = request.endpoint.get()
    path[^1] = endpoint.toMixHop().valueOr:
      return err(invalidRequest("unusable endpoint"))
    reservedIds.incl(endpoint.peerId)
  ok((path, reservedIds))

proc drawPoolNode(
    pool: MixNodePool,
    rng: Rng,
    candidateIds: var seq[PeerId],
    reservedIds: var HashSet[PeerId],
    excluded: HashSet[PeerId] = default(HashSet[PeerId]),
    request: PathRequest = PathRequest(),
    position: int = 0,
): Result[MixHop, PathSelectionError] =
  ## Try IDs in random order until one can be reserved or the candidates run out.
  ## An ID is skipped when the hop excludes it or the request forbids it at
  ## this position. Skipped IDs are restored so later hops can use them.
  ## The candidate count must fit the 32-bit range supported by rng.rand.
  var skipped: seq[PeerId]
  defer:
    candidateIds.add(skipped)
  while candidateIds.len > 0:
    let index = rng.rand(0, candidateIds.high)
    let peerId = candidateIds[index]
    candidateIds.del(index)
    if peerId in reservedIds:
      continue
    if peerId in excluded or request.isExcluded(peerId, position):
      skipped.add(peerId)
      continue
    let hop = pool.getHop(peerId).valueOr:
      continue
    reservedIds.incl(peerId)
    return ok(hop)
  err(poolShortage("not enough usable mix nodes"))

func randomHop*(excluded: seq[PeerId] = @[]): HopDescription =
  ## A fresh pool node for every path, never one of the excluded identities.
  HopDescription(kind: HopKind.Random, excluded: excluded)

func randomHopFrom*(
    sampleFrom: seq[PeerId], excluded: seq[PeerId] = @[]
): HopDescription =
  ## Like randomHop, but every draw is limited to the supplied identities. They
  ## are still resolved through the pool, so unknown or unusable ones are
  ## skipped. An empty list cannot fill the hop.
  HopDescription(
    kind: HopKind.Random, sampleFrom: Opt.some(sampleFrom), excluded: excluded
  )

func sampledHop*(count: int, excluded: seq[PeerId] = @[]): HopDescription =
  ## A retained set of count pool nodes, drawn once when the selector is created.
  HopDescription(kind: HopKind.Sampled, count: count, excluded: excluded)

func sampledHopFrom*(
    sampleFrom: seq[PeerId], count: int, excluded: seq[PeerId] = @[]
): HopDescription =
  ## Like sampledHop, but the set is drawn only from the supplied identities.
  ## They are still resolved through the pool, so unknown or unusable ones
  ## are skipped. An empty list cannot fill a set.
  HopDescription(
    kind: HopKind.Sampled,
    count: count,
    sampleFrom: Opt.some(sampleFrom),
    excluded: excluded,
  )

func explicitHop*(
    candidates: seq[PeerId], excluded: seq[PeerId] = @[]
): HopDescription =
  ## A retained set supplied by the caller. Its identities need not currently
  ## be usable; metadata is resolved when selecting paths.
  HopDescription(kind: HopKind.Explicit, candidates: candidates, excluded: excluded)

type PathSelectorParams* = object
  ## All fields are required; these parameters are copied at construction.
  pathLength*: int
  hopCount*: int
    ## Number of retained candidate sets, counted from the initiator, at most
    ## pathLength - 1.
  candidatesPerHop*: int

type SessionProfile* {.pure.} = enum
  Lite
  Standard
  Strict

func params*(profile: SessionProfile): PathSelectorParams =
  ## Presets only: construction draws the candidate sets once.
  ## Profiles do not change the default selector used by Mix.
  ## Lengths include the endpoint that Mix fixes last (the destination as
  ## exit, or this node on a reply path), so each profile keeps one pool hop
  ## beyond its retained sets: Lite 5-R-R, Standard 5-5-R, Strict 3-3-3-R.
  case profile
  of SessionProfile.Lite:
    PathSelectorParams(pathLength: 4, hopCount: 1, candidatesPerHop: 5)
  of SessionProfile.Standard:
    PathSelectorParams(pathLength: 4, hopCount: 2, candidatesPerHop: 5)
  of SessionProfile.Strict:
    PathSelectorParams(pathLength: 5, hopCount: 3, candidatesPerHop: 3)

proc sampleSet(
    pool: MixNodePool,
    rng: Rng,
    remaining: var seq[PeerId],
    reservedIds: var HashSet[PeerId],
    count: int,
    excluded: HashSet[PeerId],
    index: int,
): Result[seq[PeerId], string] =
  ## Draw one retained set without replacement from the remaining identities.
  ## Reserving each choice keeps this set disjoint from every other set.
  var ids: seq[PeerId]
  for _ in 0 ..< count:
    let node = pool.drawPoolNode(rng, remaining, reservedIds, excluded).valueOr:
      return err(error.message & " while filling candidate set " & $index)
    ids.add(node.info.peerId)
  ok(ids)

proc initHops(
    pool: MixNodePool, rng: Rng, hops: openArray[HopDescription], pathLength: int
): Result[seq[HopState], string] =
  ## Validate the hop descriptions, then draw sampled sets once. Retained sets
  ## are disjoint. Current metadata and the request's exclusions are checked
  ## during path selection.
  # A request with an endpoint has pathLength - 1 relays, so that is the most
  # that can be described. Without an endpoint the last relay is a fresh draw.
  if hops.len > pathLength - 1:
    return err("too many hop descriptions")
  var
    states: seq[HopState]
    reservedIds: HashSet[PeerId]
    samplesFromPool = false
  # Validate every hop and store its entry. Reserve explicit identities
  # before any sampling so sampled sets cannot repeat them.
  for hop in hops:
    var state = HopState(excluded: hop.excluded.toHashSet)
    case hop.kind
    of HopKind.Random:
      if hop.sampleFrom.isSome:
        state.source = Opt.some(distinctIds(hop.sampleFrom.get()))
    of HopKind.Sampled:
      if hop.count < 1:
        return err("candidate count must be positive")
      if hop.sampleFrom.isNone:
        samplesFromPool = true
    of HopKind.Explicit:
      if hop.candidates.len == 0:
        return err("candidate sets must not be empty")
      for peerId in hop.candidates:
        if peerId in reservedIds:
          return err("duplicate candidate identity")
        if peerId in state.excluded:
          return err("candidate is excluded at its own hop")
        reservedIds.incl(peerId)
      state.candidates = Opt.some(hop.candidates)
    states.add(state)

  # Sets sampled from the pool share one draw without replacement.
  const shortage = "not enough usable mix nodes for candidate sets"
  var poolIds: seq[PeerId]
  if samplesFromPool:
    poolIds = pool.peerIds()
  var available = poolIds.len
  for hop in hops:
    if hop.kind != HopKind.Sampled:
      continue
    if hop.sampleFrom.isSome:
      if hop.count > hop.sampleFrom.get().len:
        return err(shortage)
    else:
      if hop.count > available:
        return err(shortage)
      available -= hop.count

  # Fill the sampled sets in the entries stored above.
  for index, hop in hops:
    if hop.kind != HopKind.Sampled:
      continue
    let excluded = states[index].excluded
    if hop.sampleFrom.isSome:
      var source = distinctIds(hop.sampleFrom.get())
      let ids = ?pool.sampleSet(rng, source, reservedIds, hop.count, excluded, index)
      states[index].candidates = Opt.some(ids)
    else:
      let ids = ?pool.sampleSet(rng, poolIds, reservedIds, hop.count, excluded, index)
      states[index].candidates = Opt.some(ids)
  ok(states)

method pathLength*(selector: PathSelector): int {.base, gcsafe, raises: [].} =
  ## Read-only packet length, fixed when the selector is created.
  selector.pathLen

proc validateInputs(
    nodePool: MixNodePool, rng: Rng, pathLength: int
): Result[void, string] =
  ?validatePathLength(pathLength)
  if nodePool.isNil:
    return err("missing mix node pool")
  if rng.isNil:
    return err("missing CSPRNG")
  ok()

proc new*(
    T: typedesc[PathSelector],
    nodePool: MixNodePool,
    rng: Rng,
    hops: openArray[HopDescription],
    pathLength: int = DefaultPathLength,
): Result[T, string] =
  ## Describe each relay hop from the initiator outward: a fresh node for
  ## every path, a retained set drawn once, or a retained set supplied by the
  ## caller, each with optional exclusions for that hop. Hops beyond the list
  ## are fresh draws from the pool, so an empty list selects every relay at
  ## random.
  ?validateInputs(nodePool, rng, pathLength)
  let states = ?nodePool.initHops(rng, hops, pathLength)
  ok(T(pool: nodePool, rng: rng, pathLen: pathLength, hops: states))

proc new*(
    T: typedesc[PathSelector],
    nodePool: MixNodePool,
    rng: Rng,
    pathLength: int = DefaultPathLength,
): Result[T, string] =
  ## Every relay is a fresh draw from the pool.
  ?validateInputs(nodePool, rng, pathLength)
  ok(T(pool: nodePool, rng: rng, pathLen: pathLength))

proc new*(
    T: typedesc[PathSelector],
    nodePool: MixNodePool,
    rng: Rng,
    pathLength: int = DefaultPathLength,
    sampleFrom: seq[PeerId],
): Result[T, string] =
  ## Every relay is a fresh draw from the supplied identities only. They are
  ## still resolved through the pool for each path, so unknown or unusable
  ## ones are skipped. With too few usable identities, including an empty
  ## list, every request fails.
  ?validateInputs(nodePool, rng, pathLength)
  ok(
    T(
      pool: nodePool,
      rng: rng,
      pathLen: pathLength,
      sampleFrom: Opt.some(distinctIds(sampleFrom)),
    )
  )

proc paramHops(
    params: PathSelectorParams, sampleFrom: Opt[seq[PeerId]]
): Result[seq[HopDescription], string] =
  if params.hopCount < 0 or params.hopCount > params.pathLength - 1:
    return err("unsupported hop count")
  if params.candidatesPerHop < 1:
    return err("candidate count must be positive")
  var hops: seq[HopDescription]
  for _ in 0 ..< params.hopCount:
    if sampleFrom.isSome:
      hops.add(sampledHopFrom(sampleFrom.get(), params.candidatesPerHop))
    else:
      hops.add(sampledHop(params.candidatesPerHop))
  ok(hops)

proc new*(
    T: typedesc[PathSelector],
    nodePool: MixNodePool,
    rng: Rng,
    params: PathSelectorParams,
): Result[T, string] =
  ## A retained set of the same size for each of the first hopCount hops,
  ## drawn once from currently usable pool nodes. Request failures never
  ## replenish the sets.
  ?validateInputs(nodePool, rng, params.pathLength)
  let hops = ?paramHops(params, Opt.none(seq[PeerId]))
  T.new(nodePool, rng, hops, params.pathLength)

proc new*(
    T: typedesc[PathSelector],
    nodePool: MixNodePool,
    rng: Rng,
    params: PathSelectorParams,
    sampleFrom: seq[PeerId],
): Result[T, string] =
  ## Like the parameter constructor, but every retained set is drawn only
  ## from the supplied identities. Hops without a retained set still draw
  ## from the whole pool. An empty list cannot fill a set.
  ?validateInputs(nodePool, rng, params.pathLength)
  let hops = ?paramHops(params, Opt.some(sampleFrom))
  T.new(nodePool, rng, hops, params.pathLength)

proc new*(
    T: typedesc[PathSelector],
    nodePool: MixNodePool,
    rng: Rng,
    candidateSets: openArray[seq[PeerId]],
    pathLength: int = DefaultPathLength,
): Result[T, string] =
  ## One retained set per hop, as supplied: identities, grouping and order are
  ## preserved. Metadata is resolved when selecting paths, so unavailable IDs
  ## are allowed.
  var hops: seq[HopDescription]
  for ids in candidateSets:
    hops.add(explicitHop(ids))
  T.new(nodePool, rng, hops, pathLength)

method samplePath*(
    selector: PathSelector, request: PathRequest
): Result[MixPath, PathSelectionError] {.base, gcsafe, raises: [].} =
  ## Fill the relay positions of one path. selectPath validates the request
  ## and the completed path around this method.
  if selector.rng.isNil:
    return err(invalidSelector("missing CSPRNG"))

  var (path, reservedIds) = ?placeEndpoint(request, selector.pathLen)
  let relays = request.relayCount(selector.pathLen)
  # Hops are counted from the initiator, which is where forward and cover
  # paths start and where a SURB path ends.
  template positionOf(index: int): int =
    if request.purpose == PathPurpose.Surb:
      relays - 1 - index
    else:
      index

  # There are never more described hops than relays.
  let described = selector.hops.len

  # Fill retained sets first so a later draw cannot take a set's last candidate.
  for index in 0 ..< described:
    if selector.hops[index].candidates.isNone:
      continue
    let position = positionOf(index)
    # The draw consumes IDs. Keep the retained set intact for later packets.
    var remaining = selector.hops[index].candidates.get()
    path[position] = selector.nodePool.drawPoolNode(
      selector.rng,
      remaining,
      reservedIds,
      selector.hops[index].excluded,
      request,
      position,
    ).valueOr:
      return err(
        poolShortage(
          error.message & " in candidate set " & $index & " at path position " &
            $position
        )
      )

  # Then the fresh draws that have a list of their own, for the same reason.
  for index in 0 ..< described:
    if selector.hops[index].candidates.isSome or selector.hops[index].source.isNone:
      continue
    let position = positionOf(index)
    var remaining = selector.hops[index].source.get()
    path[position] = ?selector.nodePool.drawPoolNode(
      selector.rng,
      remaining,
      reservedIds,
      selector.hops[index].excluded,
      request,
      position,
    )

  # The remaining hops share one list: the selector's own, or the pool.
  const none = default(HashSet[PeerId])
  var
    common: seq[PeerId]
    loaded = false
  for index in 0 ..< relays:
    if index < described and
        (selector.hops[index].candidates.isSome or selector.hops[index].source.isSome):
      continue
    if not loaded:
      common =
        if selector.sampleFrom.isSome:
          selector.sampleFrom.get()
        else:
          selector.nodePool.peerIds()
      loaded = true
    let position = positionOf(index)
    path[position] =
      if index < described:
        ?selector.nodePool.drawPoolNode(
          selector.rng,
          common,
          reservedIds,
          selector.hops[index].excluded,
          request,
          position,
        )
      else:
        ?selector.nodePool.drawPoolNode(
          selector.rng, common, reservedIds, none, request, position
        )
  ok(path)

proc selectPath*(
    selector: PathSelector, request: PathRequest
): Result[MixPath, PathSelectionError] {.gcsafe, raises: [].} =
  ## Select and validate a path, keeping each node's encoded address.
  if selector.isNil or selector.nodePool.isNil:
    return err(invalidSelector("missing selector or pool"))
  let pathLength = selector.pathLength
  ?request.validatePathRequest(pathLength)

  # Ask the selector for a path, then check what it returned.
  let path = ?selector.samplePath(request)
  if path.len != pathLength:
    return err(invalidSelector("selector returned wrong path length"))
  var used: HashSet[PeerId]
  let relays = request.relayCount(pathLength)
  for position, hop in path:
    let peerId = hop.info.peerId
    if peerId in used:
      return err(invalidSelector("selector repeated a node"))
    used.incl(peerId)
    if position >= relays:
      if hop.info != request.endpoint.get():
        return err(invalidSelector("selector changed the endpoint"))
    elif request.isExcluded(peerId, position):
      return err(invalidSelector("selector returned an excluded node"))
  ok(path)
