# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Session candidate identities and path selection relative to the initiator.

import std/[sets, tables, algorithm]
import results
import libp2p/peerid
import libp2p/crypto/rng
import ./[path_selection, serialization, pool]

type SessionSelectorParams* = object
  ## All fields are required; these parameters are copied at construction.
  pathLength*: int
  hopCount*: int
    ## Number of session candidate sets, at most pathLength - 1. Caller-fixed
    ## hops are separate.
  candidatesPerHop*: int

type SessionProfile* {.pure.} = enum
  Lite
  Standard
  Strict

func params*(profile: SessionProfile): SessionSelectorParams =
  ## Presets only: construction initializes private state once per session.
  ## Profiles do not change the default random selector used by Mix.
  ## Lengths include the endpoint that Mix fixes last (the destination as
  ## exit, or this node on a reply path), so each profile keeps one pool hop
  ## beyond its retained sets: Lite 5-R-R, Standard 5-5-R, Strict 3-3-3-R.
  case profile
  of SessionProfile.Lite:
    SessionSelectorParams(pathLength: 4, hopCount: 1, candidatesPerHop: 5)
  of SessionProfile.Standard:
    SessionSelectorParams(pathLength: 4, hopCount: 2, candidatesPerHop: 5)
  of SessionProfile.Strict:
    SessionSelectorParams(pathLength: 5, hopCount: 3, candidatesPerHop: 3)

type
  SessionHopKind {.pure.} = enum
    Random
    Sampled
    Explicit

  SessionHop* = object
    ## Describes one relay hop, counted from the initiator outward. Build it
    ## with randomHop, sampledHop, sampledHopFrom or explicitHop.
    kind: SessionHopKind
    count: int
    candidates: seq[PeerId]
    sampleFrom: Opt[seq[PeerId]]
      ## Identities a sampled set is drawn from; none draws from the pool.
    excluded: seq[PeerId]

func randomHop*(excluded: seq[PeerId] = @[]): SessionHop =
  ## A fresh pool node for every path, never one of the excluded identities.
  SessionHop(kind: SessionHopKind.Random, excluded: excluded)

func sampledHop*(count: int, excluded: seq[PeerId] = @[]): SessionHop =
  ## A retained set of count pool nodes, drawn once when the session is created.
  SessionHop(kind: SessionHopKind.Sampled, count: count, excluded: excluded)

func sampledHopFrom*(
    sampleFrom: seq[PeerId], count: int, excluded: seq[PeerId] = @[]
): SessionHop =
  ## Like sampledHop, but the set is drawn only from the supplied identities.
  ## They are still resolved through the pool, so unknown or unusable ones
  ## are skipped. An empty list cannot fill a set.
  SessionHop(
    kind: SessionHopKind.Sampled,
    count: count,
    sampleFrom: Opt.some(sampleFrom),
    excluded: excluded,
  )

func explicitHop*(candidates: seq[PeerId], excluded: seq[PeerId] = @[]): SessionHop =
  ## A retained set supplied by the caller. Its identities need not currently
  ## be usable; metadata is resolved when selecting paths.
  SessionHop(kind: SessionHopKind.Explicit, candidates: candidates, excluded: excluded)

type
  SessionHopState = object
    candidates: Opt[seq[PeerId]]
      ## Retained set for this hop; none draws from the pool for every path.
    excluded: HashSet[PeerId] ## Never used at this hop during the session.

  SessionPathState = object
    ## Hops are ordered from the initiator outward and stay fixed for the
    ## session. Relay hops beyond the list draw from the pool without
    ## session exclusions. Caller-fixed hops are separate.
    hops: seq[SessionHopState]

func distinctIds(ids: openArray[PeerId]): seq[PeerId] =
  ## Keep the first occurrence of each identity so repeats add no weight.
  var seen: HashSet[PeerId]
  for peerId in ids:
    if not seen.containsOrIncl(peerId):
      result.add(peerId)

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
      return err(error & " while filling session candidate set " & $index)
    ids.add(node.peerId)
  ok(ids)

proc init(
    T: typedesc[SessionPathState],
    pool: MixNodePool,
    rng: Rng,
    hops: openArray[SessionHop],
    pathLength: int,
): Result[T, string] =
  ## Validate the hop descriptions, then draw sampled sets once. Retained sets
  ## are disjoint. Current metadata and request constraints are checked during
  ## path selection.
  # send and createSurb fix one endpoint, leaving pathLength - 1 relay hops.
  if hops.len < 1 or hops.len > pathLength - 1:
    return err("unsupported session hop count")
  var
    state: T
    reservedIds: HashSet[PeerId]
    hasRetainedSet = false
    samplesFromPool = false
  # Validate every hop and store its entry. Reserve explicit identities
  # before any sampling so sampled sets cannot repeat them.
  for hop in hops:
    var hopState = SessionHopState(excluded: hop.excluded.toHashSet)
    case hop.kind
    of SessionHopKind.Random:
      discard
    of SessionHopKind.Sampled:
      if hop.count < 1:
        return err("session candidate count must be positive")
      hasRetainedSet = true
      if hop.sampleFrom.isNone:
        samplesFromPool = true
    of SessionHopKind.Explicit:
      if hop.candidates.len == 0:
        return err("session candidate sets must not be empty")
      for peerId in hop.candidates:
        if peerId in reservedIds:
          return err("duplicate session candidate identity")
        if peerId in hopState.excluded:
          return err("session candidate is excluded at its own hop")
        reservedIds.incl(peerId)
      hopState.candidates = Opt.some(hop.candidates)
      hasRetainedSet = true
    state.hops.add(hopState)
  if not hasRetainedSet:
    return err("session requires at least one retained candidate set")

  # Sets sampled from the pool share one draw without replacement.
  const shortage = "not enough usable mix nodes for session candidate sets"
  var poolIds: seq[PeerId]
  if samplesFromPool:
    poolIds = pool.peerIds()
  var available = poolIds.len
  for hop in hops:
    if hop.kind != SessionHopKind.Sampled:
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
    if hop.kind != SessionHopKind.Sampled:
      continue
    let excluded = state.hops[index].excluded
    if hop.sampleFrom.isSome:
      var source = distinctIds(hop.sampleFrom.get())
      let ids = ?pool.sampleSet(rng, source, reservedIds, hop.count, excluded, index)
      state.hops[index].candidates = Opt.some(ids)
    else:
      let ids = ?pool.sampleSet(rng, poolIds, reservedIds, hop.count, excluded, index)
      state.hops[index].candidates = Opt.some(ids)
  ok(state)

func excludedAt(
    state: SessionPathState, request: PathRequest, index, position: int
): HashSet[PeerId] =
  ## Combine the request's exclusions for this packet position with the
  ## session's exclusions for the hop placed there.
  result = request.constraints.excludedNodeIds.getOrDefault(position)
  if index < state.hops.len:
    result.incl(state.hops[index].excluded)

type SessionPathSelector* = ref object of PathSelector
  state: SessionPathState
  rng: Rng
  length: int

method pathLength*(selector: SessionPathSelector): int {.gcsafe, raises: [].} =
  selector.length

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
    T: typedesc[SessionPathSelector],
    nodePool: MixNodePool,
    rng: Rng,
    hops: openArray[SessionHop],
    pathLength: int = DefaultPathLength,
): Result[T, string] =
  ## Describe each relay hop from the initiator outward: a fresh pool node per
  ## path, a retained set drawn once from the pool, or a retained set supplied
  ## by the caller, each with optional exclusions for that hop. Hops beyond
  ## the list draw from the pool. At least one hop must retain a set.
  ?validateInputs(nodePool, rng, pathLength)
  let state = ?SessionPathState.init(nodePool, rng, hops, pathLength)
  ok(T(nodePool: nodePool, rng: rng, state: state, length: pathLength))

proc new*(
    T: typedesc[SessionPathSelector],
    nodePool: MixNodePool,
    rng: Rng,
    params: SessionSelectorParams,
): Result[T, string] =
  ## Initialize once from currently usable pool nodes. State stays private
  ## and fixed for this session; request failures never replenish its sets.
  ?validateInputs(nodePool, rng, params.pathLength)
  if params.hopCount < 1 or params.hopCount > params.pathLength - 1:
    return err("unsupported session hop count")
  if params.candidatesPerHop < 1:
    return err("session candidate count must be positive")
  var hops: seq[SessionHop]
  for _ in 0 ..< params.hopCount:
    hops.add(sampledHop(params.candidatesPerHop))
  let state = ?SessionPathState.init(nodePool, rng, hops, params.pathLength)
  ok(T(nodePool: nodePool, rng: rng, state: state, length: params.pathLength))

proc new*(
    T: typedesc[SessionPathSelector],
    nodePool: MixNodePool,
    rng: Rng,
    params: SessionSelectorParams,
    sampleFrom: seq[PeerId],
): Result[T, string] =
  ## Like the parameter constructor, but every retained set is drawn only
  ## from the supplied identities. Hops without a retained set still draw
  ## from the whole pool. An empty list cannot fill a set.
  ?validateInputs(nodePool, rng, params.pathLength)
  if params.hopCount < 1 or params.hopCount > params.pathLength - 1:
    return err("unsupported session hop count")
  if params.candidatesPerHop < 1:
    return err("session candidate count must be positive")
  var hops: seq[SessionHop]
  for _ in 0 ..< params.hopCount:
    hops.add(sampledHopFrom(sampleFrom, params.candidatesPerHop))
  let state = ?SessionPathState.init(nodePool, rng, hops, params.pathLength)
  ok(T(nodePool: nodePool, rng: rng, state: state, length: params.pathLength))

proc new*(
    T: typedesc[SessionPathSelector],
    nodePool: MixNodePool,
    rng: Rng,
    candidateSets: openArray[seq[PeerId]],
    pathLength: int = DefaultPathLength,
): Result[T, string] =
  ## Advanced construction: preserve supplied identities, grouping and order.
  ## Metadata is resolved when selecting paths, so unavailable IDs are allowed.
  ?validateInputs(nodePool, rng, pathLength)
  var hops: seq[SessionHop]
  for ids in candidateSets:
    hops.add(explicitHop(ids))
  let state = ?SessionPathState.init(nodePool, rng, hops, pathLength)
  ok(T(nodePool: nodePool, rng: rng, state: state, length: pathLength))

method samplePath*(
    selector: SessionPathSelector, request: PathRequest
): Result[MixPath, string] {.gcsafe, raises: [].} =
  ## selectPath validates the request and the completed path around this method.
  if request.purpose == PathPurpose.Cover:
    return err("session selector does not support cover paths")
  if selector.rng.isNil:
    return err("missing CSPRNG")
  if selector.state.hops.len == 0:
    return err("empty session path state")

  var (path, reservedIds) = prepareFixedHops(request, selector.pathLength)
  var positions: seq[int]
  for position in 0 ..< path.len:
    if not request.constraints.fixedHops.hasKey(position):
      positions.add(position)
  let sessionHops = selector.state.hops.len
  if positions.len < sessionHops:
    return err("not enough unfilled positions for session candidate sets")
  if request.purpose == PathPurpose.Surb:
    positions.reverse()

  # Fill retained sets first so a pool draw cannot take a set's last candidate.
  for index, hop in selector.state.hops:
    if hop.candidates.isNone:
      continue
    let position = positions[index]
    # The draw consumes IDs. Keep the retained set intact for later packets.
    var remaining = hop.candidates.get()
    path[position] = selector.nodePool.drawPoolNode(
      selector.rng,
      remaining,
      reservedIds,
      selector.state.excludedAt(request, index, position),
    ).valueOr:
      return err(
        error & " in session candidate set " & $index & " at path position " & $position
      )

  # Remaining hops draw from the pool: listed random hops, then unlisted ones.
  var
    candidateIds: seq[PeerId]
    poolLoaded = false
  for index, position in positions:
    if index < sessionHops and selector.state.hops[index].candidates.isSome:
      continue
    if not poolLoaded:
      candidateIds = selector.nodePool.peerIds()
      poolLoaded = true
    path[position] = ?selector.nodePool.drawPoolNode(
      selector.rng,
      candidateIds,
      reservedIds,
      selector.state.excludedAt(request, index, position),
    )
  ok(path)
