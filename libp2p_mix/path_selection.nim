# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Shared requests and validation for path selection strategies, independent
## of packet construction and transport sessions.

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

  PathSelector* = ref object of RootObj
    nodePool*: MixNodePool
      ## Shared pool reference, not a copy. Strategies read current node data
      ## without modifying the pool.

  RandomPathSelector* = ref object of PathSelector
    rng: Rng
    length: int
    sampleFrom: Opt[seq[PeerId]]
      ## Identities every sampled hop is drawn from; none draws from the pool.

method pathLength*(selector: PathSelector): int {.base, gcsafe, raises: [].} =
  ## Read-only packet length. Concrete strategies must implement this getter.
  raiseAssert "pathLength must be implemented by concrete path selector types"

method pathLength*(selector: RandomPathSelector): int {.gcsafe, raises: [].} =
  selector.length

func poolShortage*(message: string): PathSelectionError =
  PathSelectionError(kind: PathSelectionErrorKind.PoolShortage, message: message)

func invalidRequest*(message: string): PathSelectionError =
  PathSelectionError(kind: PathSelectionErrorKind.InvalidRequest, message: message)

func invalidSelector*(message: string): PathSelectionError =
  PathSelectionError(kind: PathSelectionErrorKind.InvalidSelector, message: message)

func `$`*(error: PathSelectionError): string =
  error.message

func validatePathLength*(pathLength: int): Result[void, string] =
  if pathLength < MinPathLength or pathLength > MaxPathLength:
    return err("unsupported path length")
  ok()

func relayCount*(request: PathRequest, pathLength: int): int =
  ## Positions the selector fills: all of them, or all but the endpoint.
  if request.endpoint.isSome:
    pathLength - 1
  else:
    pathLength

func excludedAt*(request: PathRequest, position: int): HashSet[PeerId] =
  ## Identities the request forbids at a zero-based relay position.
  if position == 0 and request.excludedFirstHop.len > 0:
    request.excluded + request.excludedFirstHop
  else:
    request.excluded

proc hasRoutingInfo(info: MixPubInfo): bool =
  info.mixPubKey != default(FieldElement) and
    multiAddrToBytes(info.peerId, info.multiAddr).isOk

proc validatePathRequest*(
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

method samplePath*(
    selector: PathSelector, request: PathRequest
): Result[MixPath, PathSelectionError] {.base, gcsafe, raises: [].} =
  ## Here is where the path selection strategy does its job:
  ## - Apply the request's endpoint and exclusions
  ## - Fill-in the rest of the mix nodes in the path based on the strategy and the current pool state
  ## - return an error if it is not possible to fulfil the request
  ## The request is not validated here.
  raiseAssert "samplePath must be implemented by concrete path selector types"

proc new*(
    T: typedesc[RandomPathSelector],
    nodePool: MixNodePool,
    rng: Rng,
    pathLength: int = DefaultPathLength,
): T =
  doAssert not rng.isNil, "path selection requires a CSPRNG"
  doAssert validatePathLength(pathLength).isOk, "unsupported path length"
  T(nodePool: nodePool, rng: rng, length: pathLength)

func distinctIds*(ids: openArray[PeerId]): seq[PeerId] =
  ## Keep the first occurrence of each identity so repeats add no weight.
  var seen: HashSet[PeerId]
  for peerId in ids:
    if not seen.containsOrIncl(peerId):
      result.add(peerId)

proc new*(
    T: typedesc[RandomPathSelector],
    nodePool: MixNodePool,
    rng: Rng,
    pathLength: int = DefaultPathLength,
    sampleFrom: seq[PeerId],
): T =
  ## Draw every sampled hop only from the supplied identities. They are still
  ## resolved through the pool for each path, so unknown or unusable ones are
  ## skipped. With too few usable identities, including an empty list, every
  ## request fails.
  doAssert not rng.isNil, "path selection requires a CSPRNG"
  doAssert validatePathLength(pathLength).isOk, "unsupported path length"
  T(
    nodePool: nodePool,
    rng: rng,
    length: pathLength,
    sampleFrom: Opt.some(distinctIds(sampleFrom)),
  )

proc placeEndpoint*(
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

proc drawPoolNode*(
    pool: MixNodePool,
    rng: Rng,
    candidateIds: var seq[PeerId],
    reservedIds: var HashSet[PeerId],
    excludedAtPosition: HashSet[PeerId] = default(HashSet[PeerId]),
): Result[MixHop, PathSelectionError] =
  ## Try IDs in random order until one can be reserved or the candidates run out.
  ## Restore IDs excluded only at this position so later hops can use them.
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
    if peerId in excludedAtPosition:
      skipped.add(peerId)
      continue
    let hop = pool.getHop(peerId).valueOr:
      continue
    reservedIds.incl(peerId)
    return ok(hop)
  err(poolShortage("not enough usable mix nodes"))

method samplePath*(
    selector: RandomPathSelector, request: PathRequest
): Result[MixPath, PathSelectionError] {.gcsafe, raises: [].} =
  if selector.rng.isNil:
    return err(invalidSelector("missing CSPRNG"))

  let pathLength = selector.pathLength
  var (path, reservedIds) = ?placeEndpoint(request, pathLength)
  # The draw consumes IDs, so work on a copy for this request.
  var candidateIds =
    if selector.sampleFrom.isSome:
      selector.sampleFrom.get()
    else:
      selector.nodePool.peerIds()
  for position in 0 ..< request.relayCount(pathLength):
    path[position] = ?selector.nodePool.drawPoolNode(
      selector.rng, candidateIds, reservedIds, request.excludedAt(position)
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

  ## call the path selector and validate the returned path.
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
    elif peerId in request.excluded or
        (position == 0 and peerId in request.excludedFirstHop):
      return err(invalidSelector("selector returned an excluded node"))
  ok(path)
