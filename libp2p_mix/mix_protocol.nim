# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import chronicles, chronos, sequtils, results, sets
import std/[strformat, tables], metrics
import
  ./[
    curve25519, delay, padding, mix_message, mix_node, sphinx, serialization,
    tag_manager, mix_metrics, exit_layer, multiaddr, exit_connection, spam_protection,
    delay_strategy, pool, cover_traffic, surb_store, key_rotation,
  ]
import libp2p/protocols/protocol
import libp2p/stream/[connection, lpstream]
import libp2p/[switch, multicodec, peeraddrpolicy, peerinfo, varint]
import libp2p/crypto/crypto
import nimcrypto/utils # burnMem
import libp2p/utils/heartbeat

export pool
export SurbStore, SurbSession

when defined(enable_mix_benchmarks):
  import ./benchmark
  from times import getTime, toUnixFloat, `-`, initTime, `$`, inMilliseconds, Time
logScope:
  topics = "mix_protocol"

const MixProtocolID* = "/mix/1.0.0"

const CoverTrafficCodec* = "/mix/cover/1.0.0"
  ## Reserved codec for cover traffic packets. Cover packets use this codec
  ## so the exit node can identify and silently discard returning cover traffic.

const DefaultHopBackoff* = chronos.minutes(1)
  ## How long a first hop that failed a dial is not selected as the first hop.

const HopStreamDrainTimeout = chronos.seconds(5)
  ## How long a closed hop stream is still read while the next hop closes its
  ## side. It bounds how long `stop` waits for the hop streams.

const PoolSizeUpdateInterval = chronos.seconds(10)
  ## The timer of `mix_pool_size` counts the usable pool members this often, which
  ## is shorter than the usual scrape interval of a metrics server.

type
  HopDial = Future[Connection].Raising([DialFailedError, CancelledError])
    ## A dial of a hop, as `switch.dial` returns it.

  OtherAddressDialError = object of DialFailedError
    ## A caller of `getConn` waited for a dial of another address, and it failed.
    ## It is no failure of the address of the caller.

func isCoverTraffic*(msg: MixMessage): bool =
  ## Returns true if the message is a cover traffic packet.
  msg.codec == CoverTrafficCodec

## Mix Protocol defines a decentralized anonymous message routing layer for libp2p networks.
## It enables sender anonymity by routing each message through a decentralized mix overlay
## network composed of participating libp2p nodes, known as mix nodes. Each message is
## routed independently in a stateless manner, allowing other libp2p protocols to selectively
## anonymize messages without modifying their core protocol behavior.
type
  MixDelivery* = object
    service*: string
    payload*: seq[byte]

  MixDeliveryHandler* =
    proc(delivery: MixDelivery): Future[void] {.async: (raises: [CancelledError]).}

  RawSurbReplyDisposition* {.pure.} = enum
    Unhandled
    Handled

  RawSurbReplyHandler* = proc(reply: RawSurbReply): Future[RawSurbReplyDisposition] {.
    async: (raises: [CancelledError])
  .}

  CoverState = object ## Lifecycle of the cover traffic.
    baseSlots: Opt[int]
      ## The rate limit a membership needs to be usable, set with `coverConf`.
    usable: Opt[bool] ## The last membership seen, for logging its changes.
    limitApplied: bool ## Whether the slot pool has a membership's rate limit.
    running: bool ## Whether `runCover` last started the cover traffic.
    driving: Future[void].Raising([]) ## The last `runCover`.

  ForwardRejection = enum
    ## Why a forwarded packet or a SURB reply gets no forwarding slot.
    MembershipNotUsable = "the membership is not usable"
    ForwardingShareUsedUp = "no forwarding slot is left in this epoch"

  MixProtocol* = ref object of LPProtocol
    mixNodeInfo: MixNodeInfo
    switch*: Switch
    relayPool: MixNodePool
    tagManager: TagManager
    exitLayer: ExitLayer
    rng: Rng
    surbStore: SurbStore
      ## Reply credentials for SURBs this node has issued. Expires entries whose
      ## reply never arrives; see surb_store.nim.
    deliveryHandlers: Table[string, MixDeliveryHandler]
    rawSurbReplyHandler: RawSurbReplyHandler
    destReadBehaviors: TableRef[string, DestReadBehavior]
    connPool: Table[PeerId, Connection]
    dialing: Table[PeerId, tuple[dial: HopDial, addrs: seq[MultiAddress]]]
      ## The dial in flight for each hop. Concurrent callers of getConn await
      ## the same dial and share its result.
      ## `addrs` are the addresses that the dial uses.
      ## The library dials through the switch of libp2p.
      ## The switch has one dial lock and one set of connections for each peer.
      ## So a second dial of the peer at other addresses waits for the first dial.
      ## A forward and a reply dial the address that the sender of the packet gave.
      ## So a caller can wait for a dial of an address that it did not select.
    hopReaders: Table[Connection, Future[void]]
      ## The `readHopStream` future of each hop stream, keyed by the stream that
      ## it reads, so that the reader of a stream can be found from the stream.
    hopDrainTimeout: Duration
      ## `HopStreamDrainTimeout`, kept in a field so that tests can shorten it.
    backedOffUntil: Table[PeerId, Moment]
      ## The moment until which a first hop that failed a dial is not the first hop.
    hopBackoff: Duration
    poolSizeLoop: Future[void] ## The timer that sets `mix_pool_size`.
    spamProtection: Opt[SpamProtection]
    delayStrategy: DelayStrategy
    coverTraffic: Opt[CoverTraffic]
      ## Set only in `init`, which also wires the callbacks the cover traffic
      ## uses.
    cover: CoverState
    forwardingShareWarnedEpoch: Opt[uint64]
    keyRing: Opt[MixKeyRing]
    ongoingMixMessages: Table[uint64, Future[void]]
      ## In-flight handleMixMessages futures, cancelled on stop. Keyed so
      ## removal on completion is O(1).
    nextMixMessageId: uint64
    ongoingLocalSends: Table[uint64, FutureBase]
      ## In-flight local sends, cancelled on stop.
    nextLocalSendId: uint64

func nodePool*(mixProto: MixProtocol): MixNodePool =
  ## Relays can be added and removed from the pool configured during initialization.
  mixProto.relayPool

proc registerMixDeliveryHandler*(
    mixProto: MixProtocol, service: string, handler: MixDeliveryHandler
): Result[void, string] =
  ## Handlers must handle their own recoverable errors. The callback's async
  ## effect type permits only CancelledError, which propagates to the owner.
  if service.len == 0:
    return err("Mix delivery service must not be empty")

  if handler.isNil:
    return err("Mix delivery handler must not be nil")

  if mixProto.deliveryHandlers.hasKey(service):
    return err("Mix delivery handler is already registered for service: " & service)

  mixProto.deliveryHandlers[service] = handler
  ok()

proc unregisterMixDeliveryHandler*(mixProto: MixProtocol, service: string) =
  mixProto.deliveryHandlers.del(service)

proc registerRawSurbReplyHandler*(
    mixProto: MixProtocol, handler: RawSurbReplyHandler
): Result[void, string] =
  ## Each MixProtocol accepts one raw reply handler. A host with multiple
  ## plug-ins routes replies by identifier inside that handler. Return Unhandled
  ## for unknown identifiers so embedded connections can receive their replies.
  ## Handlers must handle their own recoverable errors. Only CancelledError may escape the callback; cancellation
  ## propagates instead of invoking the embedded-connection fallback.
  if handler.isNil:
    return err("raw SURB reply handler must not be nil")

  if not mixProto.rawSurbReplyHandler.isNil:
    return err("raw SURB reply handler is already registered")

  mixProto.rawSurbReplyHandler = handler
  ok()

proc unregisterRawSurbReplyHandler*(mixProto: MixProtocol) =
  mixProto.rawSurbReplyHandler = nil

proc hasDestReadBehavior*(mixProto: MixProtocol, codec: string): bool =
  return mixProto.destReadBehaviors.hasKey(codec)

proc registerDestReadBehavior*(
    mixProto: MixProtocol, codec: string, behavior: DestReadBehavior
) =
  mixProto.destReadBehaviors[codec] = behavior

func keyRotationEnabled*(mixProto: MixProtocol): bool {.raises: [].} =
  ## Whether this instance was configured with a key ring, even before startup.
  mixProto.keyRing.isSome()

proc ownMixPubKey(mixProto: MixProtocol): Result[FieldElement, string] {.raises: [].} =
  ## The public key for this node's own hop in a packet built now.
  let ring = mixProto.keyRing.valueOr:
    return ok(mixProto.mixNodeInfo.mixPubKey)
  let key = ring.currentPublicKey().valueOr:
    return err("No current mix key")
  ok(key)

proc localMixPubInfo*(
    mixProto: MixProtocol
): Result[MixPubInfo, string] {.raises: [].} =
  ## This node's record, with its current mix key. With a key ring there is no
  ## key before start or after stop, and the record is replaced at each rotation,
  ## so publish through the ring's key handler (Mix Key Rotation spec §4).
  var info = mixProto.mixNodeInfo.toMixPubInfo()
  info.mixPubKey = ?mixProto.ownMixPubKey()
  ok(info)

proc setLocalMultiAddr*(
    mixProto: MixProtocol, multiAddr: MultiAddress
): Result[void, string] {.raises: [].} =
  ## Update the multiaddr used as this node's self hop (SURBs, cover traffic)
  ## and by ``localMixPubInfo``. Must be a mix-encodable transport address
  ## without a trailing destination ``/p2p/<peerId>``; circuit-relay form is ok.
  ## Already-issued SURBs are not updated.
  discard multiAddrToBytes(mixProto.mixNodeInfo.peerId, multiAddr).valueOr:
    return err("invalid local multiaddress: " & error)
  mixProto.mixNodeInfo.multiAddr = multiAddr
  ok()

proc surbCredsLen*(mixProto: MixProtocol): int =
  mixProto.surbStore.len

proc cryptoRandomInt(rng: Rng, max: int): Result[int, string] =
  if max == 0:
    return err("Max cannot be zero.")
  let bound = uint64(max)
  let threshold = (0'u64 - bound) mod bound
  while true:
    let value = rng.generate(uint64)
    if value >= threshold:
      return ok(int(value mod bound))

proc runPoolSizeLoop(mixProto: MixProtocol) {.async: (raises: [CancelledError]).} =
  ## Sets `mix_pool_size` to the number of pool members that a path can use.
  ## The gauge is process-wide, so it shows the count of whichever `MixProtocol`
  ## counted last.
  heartbeat "Mix pool size", PoolSizeUpdateInterval:
    mix_pool_size.set(mixProto.nodePool.countUsable().int64)

proc hopIsBackedOff(mixProto: MixProtocol, peerId: PeerId): bool =
  ## True while `peerId` waits out a failed dial. Only the first hop is filtered.
  ## It is the one hop this node both selects and dials.
  Moment.now() < mixProto.backedOffUntil.getOrDefault(peerId)

proc backOffHop(mixProto: MixProtocol, peerId: PeerId, failure: ref DialFailedError) =
  ## Record a failed dial of `peerId`, and delete the entries whose backoff ended.
  ## An `OtherAddressDialError` records nothing.
  if failure of OtherAddressDialError:
    return
  let now = Moment.now()
  var expired: seq[PeerId]
  for backedOff, until in mixProto.backedOffUntil:
    if now >= until:
      expired.add(backedOff)
  for backedOff in expired:
    mixProto.backedOffUntil.del(backedOff)
  mixProto.backedOffUntil[peerId] = now + mixProto.hopBackoff

proc readHopStream(conn: Connection) {.async: (raises: [CancelledError]).} =
  ## Read `conn` until it ends, and discard what it carries.
  ## This node only writes to a hop stream. libp2p 2.5 can return the stream
  ## of a dial before the next hop has acknowledged the protocol, and only a
  ## read takes that acknowledgement off the stream. An mplex connection
  ## delivers no other stream while the acknowledgement is unread.
  var buf: array[64, byte]
  try:
    while not conn.atEof:
      # The byte count is not needed: `handleMixNodeConnection` on the next hop
      # never writes, so the bytes are only libp2p's protocol acknowledgement.
      discard await conn.readOnce(addr buf[0], buf.len)
  except LPStreamError as e:
    trace "Hop stream ended", conn, err = e.msg

proc spawnHopReader(mixProto: MixProtocol, conn: Connection) =
  ## Start `readHopStream` for `conn`, track its future in `hopReaders`, and
  ## remove it from there when it finishes.
  let fut = readHopStream(conn)
  mixProto.hopReaders[conn] = fut
  fut.addCallback(
    proc(_: pointer) {.gcsafe, raises: [].} =
      mixProto.hopReaders.del(conn)
  )

proc retireHopStream(mixProto: MixProtocol, conn: Connection) {.async: (raises: []).} =
  ## Close `conn`, read it until the next hop closes its side, and cancel the
  ## reader if that takes longer than `hopDrainTimeout`.
  ## `close` ends only this node's side of the stream. Whatever the next hop
  ## sends after the reader is gone stays unread, and an mplex connection
  ## delivers no other stream while a frame is unread.
  if conn notin mixProto.hopReaders:
    # A stream from a dial that completed during `stop` has no reader.
    mixProto.spawnHopReader(conn)
  let reader = mixProto.hopReaders.getOrDefault(conn)
  await conn.close()
  try:
    discard await reader.withTimeout(mixProto.hopDrainTimeout)
  except CancelledError:
    # Cancelling `withTimeout` cancels the reader too, so the stream is
    # retired early rather than left with a reader.
    discard
  await reader.cancelAndWait()

proc removeClosedConnections(
    mixProto: MixProtocol, failed: Connection
) {.async: (raises: []).} =
  ## Take `failed` and the streams of disconnected peers out of the pool and
  ## retire them.
  var stale: seq[tuple[peerId: PeerId, conn: Connection]]
  for peerId, conn in mixProto.connPool:
    if conn == failed or not mixProto.switch.isConnected(peerId):
      stale.add((peerId, conn))
  for (peerId, _) in stale:
    mixProto.connPool.del(peerId)
  let retiring = stale.mapIt(mixProto.retireHopStream(it.conn))
  try:
    await allFutures(retiring)
  except CancelledError:
    await noCancel allFutures(retiring.mapIt(it.cancelAndWait()))

proc startDial(
    mixProto: MixProtocol, pid: PeerId, addrs: seq[MultiAddress], codecs: seq[string]
): HopDial =
  ## Start the one dial of `pid` that concurrent callers of `getConn` share, and
  ## keep it in `dialing` until it finishes.
  let dial = mixProto.switch.dial(pid, addrs, codecs)
  mixProto.dialing[pid] = (dial: dial, addrs: addrs)
  dial.addCallback(
    proc(_: pointer) {.gcsafe, raises: [].} =
      mixProto.dialing.del(pid)
      if dial.completed():
        mixProto.backedOffUntil.del(pid)
        if mixProto.started:
          mixProto.connPool[pid] = dial.value
          mixProto.spawnHopReader(dial.value)
  )
  dial

proc getConn(
    mixProto: MixProtocol,
    pid: PeerId,
    addrs: seq[MultiAddress],
    codecs: seq[string],
    failed: Connection = nil,
): Future[Connection] {.async: (raises: [DialFailedError, CancelledError]).} =
  ## Return the cached stream to `pid`, or the result of the one dial in flight.
  ## `failed` is a cached stream whose write failed. It is closed and replaced.
  if not failed.isNil:
    await mixProto.removeClosedConnections(failed)
  mixProto.connPool.withValue(pid, conn):
    return conn[]
  if not mixProto.started:
    raise newException(DialFailedError, "mix protocol is not running")
  let inFlight = mixProto.dialing.getOrDefault(pid)
  let dialOfOtherAddrs = not inFlight.dial.isNil and inFlight.addrs != addrs
  let dial =
    if inFlight.dial.isNil:
      mixProto.startDial(pid, addrs, codecs)
    else:
      inFlight.dial
  await dial.join()
  if dial.cancelled():
    # Only `stop` cancels a shared dial. A caller cancelled in `join` raises
    # before this line.
    raise newException(DialFailedError, "mix protocol stopped during the dial")
  if not mixProto.started:
    # The dial completed after the stop began. The stop closes its stream, so
    # no caller writes to it.
    raise newException(DialFailedError, "mix protocol stopped during the dial")
  if dial.failed() and dialOfOtherAddrs:
    # A caller waits for one dial at most.
    # So it does not dial its own addresses after this failure.
    let failure = dial.error
    raise newException(
      OtherAddressDialError, "a dial of other addresses failed: " & failure.msg, failure
    )
  try:
    return dial.read()
  except FuturePendingError:
    raiseAssert "join returned with the dial still pending"

proc writeLpWithRetry(
    mixProto: MixProtocol,
    c: Connection,
    pid: PeerId,
    addrs: seq[MultiAddress],
    codecs: seq[string],
    payload: seq[byte],
) {.async: (raises: [DialFailedError, LPStreamError, CancelledError]).} =
  try:
    await c.writeLp(payload)
  except LPStreamClosedError, LPStreamResetError, LPStreamRemoteClosedError,
      LPStreamConnDownError:
    let replacement = await mixProto.getConn(pid, addrs, codecs, failed = c)
    await replacement.writeLp(payload)

func countsHidden*(mixProto: MixProtocol): bool {.raises: [].} =
  ## Whether to hide the counts and logs that, with the tick rate and the used
  ## slots, give this node's own messages and replies (Mix Cover Traffic spec §9.2).
  mixProto.coverTraffic.isSome

proc generateAndAppendProof(
    mixProto: MixProtocol,
    packet: seq[byte],
    label: string,
    hideErrors: bool,
    epoch: Opt[uint64] = Opt.none(uint64),
): Future[Result[tuple[packet: seq[byte], proofToken: seq[byte]], string]] {.
    async: (raises: [CancelledError])
.} =
  ## Generate spam protection proof and append it to the packet.
  ## Returns the packet with proof appended and an opaque proof token
  ## for proof slot tracking. A proof that this procedure rejects is reclaimed
  ## here, because it never leaves this node. Failures are counted under `label`
  ## unless `hideErrors`.
  let spamProtection = mixProto.spamProtection.valueOr:
    return ok((packet, newSeq[byte]()))

  let bindingData = packet
  let generated =
    if epoch.isSome:
      await spamProtection.generateProofAsync(bindingData, epoch.get())
    else:
      await spamProtection.generateProofAsync(bindingData)
  let proofResult = generated.mapErr(
    proc(e: string): string =
      hideErrors.countError(label, "SPAM_PROOF_GEN_FAILED"):
        discard
      fmt"Failed to generate spam protection proof: {e}"
  ).valueOr:
    return err(error)

  if proofResult.proof.len != spamProtection.proofSize:
    if proofResult.token.len > 0:
      spamProtection.reclaimProofToken(proofResult.token)
    return err(
      "Spam protection provider returned proof size " & $proofResult.proof.len &
        ", expected " & $spamProtection.proofSize
    )

  let packetWithProof = appendProofToPacket(packet, proofResult.proof)
    .mapErr(
      proc(e: string): string =
        hideErrors.countError(label, "SPAM_PROOF_EMBED_FAILED"):
          discard
        fmt"Failed to append spam protection proof: {e}"
    ).valueOr:
      if proofResult.token.len > 0:
        spamProtection.reclaimProofToken(proofResult.token)
      return err(error)

  return ok((packetWithProof, proofResult.token))

proc extractProof(
    mixProto: MixProtocol, packetWithProof: var seq[byte], label: string
): Result[tuple[sphinxPacket: seq[byte], proof: seq[byte]], string] =
  ## Extract spam protection proof from the packet without verifying.
  ## Returns the Sphinx packet and the extracted proof.

  let spamProtection = mixProto.spamProtection.valueOr:
    return ok((sphinxPacket: packetWithProof, proof: newSeq[byte](0)))

  let (packet, proofData) = extractProofFromPacket(packetWithProof, spamProtection)
    .mapErr(
      proc(e: string): string =
        mix_messages_error.inc(labelValues = [label, "SPAM_PROOF_EXTRACTION_FAILED"])
        fmt"Failed to extract spam protection proof: {e}"
    ).valueOr:
      return err(error)

  ok((sphinxPacket: packet, proof: proofData))

proc verifyProof(
    mixProto: MixProtocol, sphinxPacket: seq[byte], proof: seq[byte], label: string
): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
  ## Verify a previously extracted spam protection proof.
  let spamProtection = mixProto.spamProtection.valueOr:
    return ok()

  let bindingData = sphinxPacket

  let verifyResult = (await spamProtection.verifyProofAsync(proof, bindingData)).valueOr:
    mix_messages_error.inc(labelValues = [label, "SPAM_PROOF_VERIFY_ERROR"])
    return err(fmt"Spam protection proof verification error: {error}")

  if not verifyResult:
    mix_messages_error.inc(labelValues = [label, "SPAM_PROOF_INVALID"])
    return err("Spam protection proof verification failed")

  if not mixProto.countsHidden():
    trace "Spam protection proof verified successfully"
  return ok()

type PacketKey = object
  ## The key a received packet was built for, found before its spam proof is
  ## verified.
  case rotating: bool
  of true:
    match: KeyMatch
  of false:
    sharedSecret: FieldElement

proc checkPacketKey(
    mixProto: MixProtocol, sphinxPacket: SphinxPacket
): Opt[PacketKey] {.raises: [].} =
  ## None when the packet is discarded; the reason is counted here.
  let ring = mixProto.keyRing.valueOr:
    var replay = checkReplay(
      sphinxPacket, mixProto.mixNodeInfo.mixPrivKey, mixProto.tagManager
    ).valueOr:
      error "Replay check failed", err = error
      mix_messages_error.inc(labelValues = ["Intermediate/Exit", "INVALID_SPHINX"])
      return Opt.none(PacketKey)
    defer:
      burnMem(replay.sharedSecret)
    if replay.isReplay:
      mix_messages_error.inc(labelValues = ["Intermediate/Exit", "DUPLICATE"])
      return Opt.none(PacketKey)
    return Opt.some(PacketKey(rotating: false, sharedSecret: replay.sharedSecret))

  var match = matchKey(sphinxPacket, ring.candidates()).valueOr:
    error "Key matching failed", err = error
    mix_messages_error.inc(labelValues = ["Intermediate/Exit", "INVALID_SPHINX"])
    return Opt.none(PacketKey)
  defer:
    match.wipe()
  let reason =
    case match.status
    of KeyMatched:
      return Opt.some(PacketKey(rotating: true, match: match))
    of KeyReplayed:
      "DUPLICATE"
    of KeyTableFull:
      "REPLAY_CACHE_FULL"
    of NoKeyMatched:
      "INVALID_MAC"
  mix_messages_error.inc(labelValues = ["Intermediate/Exit", reason])
  Opt.none(PacketKey)

proc wipe(key: var PacketKey) {.raises: [].} =
  ## Processing wipes the shared secret only when it runs; this covers every
  ## other way out, such as a failed spam proof (Mix Key Rotation spec §3.3).
  if key.rotating:
    key.match.wipe()
  else:
    burnMem(key.sharedSecret)

proc processWithKey(
    mixProto: MixProtocol, sphinxPacket: SphinxPacket, key: var PacketKey
): Result[ProcessedSphinxPacket, string] {.raises: [].} =
  if key.rotating:
    processSphinxPacket(sphinxPacket, key.match)
  else:
    processSphinxPacket(
      sphinxPacket,
      mixProto.mixNodeInfo.mixPrivKey,
      mixProto.tagManager,
      Opt.some(key.sharedSecret),
    )

proc countSendError(mixProto: MixProtocol, label, reason: string) {.raises: [].} =
  ## Counts an error that follows this node's own sends and replies, unless
  ## hidden (`countsHidden`).
  mixProto.countsHidden().countError(label, reason):
    discard

func rateLimitOf(membership: MixMembership): int {.raises: [].} =
  ## `R_node`: one slot per proof the membership allows.
  int(min(membership.rateLimit, uint64(int32.high)))

func membershipUsable(mixProto: MixProtocol): bool {.raises: [].} =
  ## Whether this node may originate, forward and reply. Always so unless
  ## `coverConf` ties it to a membership.
  let baseSlots = mixProto.cover.baseSlots.valueOr:
    return true
  let membership = mixProto.spamProtection.get().membership()
  membership.state == MixMembershipState.Ready and membership.rateLimitOf() >= baseSlots

proc claimForward(
    mixProto: MixProtocol
): Result[Opt[SlotClaim], ForwardRejection] {.raises: [].} =
  ## Claims the forwarding slot of a packet to forward or a SURB reply, none
  ## without cover traffic.
  let ct = mixProto.coverTraffic.valueOr:
    return ok(Opt.none(SlotClaim))
  # Not whether the clock runs: a stop held by a proof delays its next start,
  # and forwards need not wait for it.
  if not mixProto.membershipUsable():
    return err(MembershipNotUsable)
  let claim = ct.slotPool.claimSlot(Forward).valueOr:
    return err(ForwardingShareUsedUp)
  ok(Opt.some(claim))

proc recordForwardDrop(mixProto: MixProtocol, reason: ForwardRejection) {.raises: [].} =
  ## Counts a forward dropped for `reason`, which may be exported (Mix Cover
  ## Traffic spec §9.2). Warns once per epoch when the forwarding share is used up.
  if reason == MembershipNotUsable:
    mix_messages_error.inc(labelValues = ["Intermediate", "MEMBERSHIP_NOT_USABLE"])
    return
  let ct = mixProto.coverTraffic.valueOr:
    return
  mix_messages_error.inc(labelValues = ["Intermediate", "SLOT_EXHAUSTED"])
  mix_slot_claim_rejected.inc(labelValues = ["forward"])
  let epoch = ct.slotPool.epoch
  if mixProto.forwardingShareWarnedEpoch != Opt.some(epoch):
    mixProto.forwardingShareWarnedEpoch = Opt.some(epoch)
    warn "Forwarding share exhausted, dropping forwarded packet", epoch

proc returnSlot(mixProto: MixProtocol, claim: Opt[SlotClaim]) {.raises: [].} =
  ## Return a claimed slot. Does nothing without cover traffic or a claim.
  let ct = mixProto.coverTraffic.valueOr:
    return
  let slot = claim.valueOr:
    return
  ct.slotPool.returnSlot(slot)

func fromEarlierEpoch(
    mixProto: MixProtocol, claim: Opt[SlotClaim]
): bool {.raises: [].} =
  let slot = claim.valueOr:
    return false
  let ct = mixProto.coverTraffic.valueOr:
    return false
  not ct.slotPool.isCurrent(slot)

proc refundUnwritten(
    mixProto: MixProtocol, claim: Opt[SlotClaim], proofToken: seq[byte]
) {.raises: [].} =
  ## Refund a proved packet that this node did not write. An empty token, or a
  ## claim from an earlier epoch, refunds nothing (see `ProofResult.token`).
  # Not for use after a write attempt: the next hop may hold the proof, and
  # reusing its message index in this epoch would be an RLN double-signal.
  let spamProtection = mixProto.spamProtection.valueOr:
    mixProto.returnSlot(claim)
    return
  if mixProto.fromEarlierEpoch(claim):
    # Its message index may be in use in the current epoch.
    return
  if proofToken.len == 0:
    return
  # Assumes the mechanism releases the message index, since
  # `reclaimProofToken` does not report whether it did.
  spamProtection.reclaimProofToken(proofToken)
  mixProto.returnSlot(claim)

proc refundCancelledHold(
    mixProto: MixProtocol,
    claim: Opt[SlotClaim],
    proofGen: Future[Result[tuple[packet: seq[byte], proofToken: seq[byte]], string]],
) {.async: (raises: []).} =
  ## Refund a packet that was cancelled in its hold, the wait before its first
  ## dial. A proof can still finish after the cancel, so this procedure cancels
  ## the proof generation and waits for it to end. If the cancel ended it, or
  ## it failed, the slot stays claimed, because the DoS protection mechanism
  ## may have used the message index (Mix Cover Traffic spec §4.2).
  await proofGen.cancelAndWait()
  if proofGen.completed():
    let proved = proofGen.value().valueOr:
      return
    mixProto.refundUnwritten(claim, proved.proofToken)

type
  ReplyRecoveryErrorKind* {.pure.} = enum
    SphinxRecoveryFailed
    PayloadDecodingFailed

  ReplyRecoveryError* = object
    kind*: ReplyRecoveryErrorKind
    message*: string

proc decodeReplyPayload(recovered: seq[byte]): Result[seq[byte], string] =
  let unpadded = removePadding(recovered).valueOr:
    return err("invalid reply padding: " & error)

  let mixMessage = MixMessage.deserialize(unpadded).valueOr:
    return err("invalid reply message: " & error)

  if mixMessage.codec.len > 0:
    return err("unexpected codec in SURB reply")

  ok(mixMessage.message)

proc recoverReply*(
    credential: ReplyCredential, reply: RawSurbReply
): Result[seq[byte], ReplyRecoveryError] =
  let recovered = recoverSphinxReply(credential, reply).valueOr:
    return err(
      ReplyRecoveryError(
        kind: ReplyRecoveryErrorKind.SphinxRecoveryFailed, message: error
      )
    )

  let payload = decodeReplyPayload(recovered).valueOr:
    return err(
      ReplyRecoveryError(
        kind: ReplyRecoveryErrorKind.PayloadDecodingFailed, message: error
      )
    )

  ok(payload)

method handleMixMessages*(
    mixProto: MixProtocol,
    fromPeerId: PeerId,
    receivedBytes: sink seq[byte],
    metadataBytes: sink seq[byte],
) {.base, async: (raises: [LPStreamError, CancelledError]).} =
  when defined(enable_mix_benchmarks):
    let startTime = getTime()

    if metadataBytes.len == 0:
      mix_messages_error.inc(labelValues = ["Intermediate/Exit", "NO_DATA"])
      return # No data, end of stream

  if receivedBytes.len == 0:
    mix_messages_error.inc(labelValues = ["Intermediate/Exit", "NO_DATA"])
    return # No data, end of stream

  # Step 1: Extract spam proof
  # Note: extractProof takes var to enable zero-copy truncation
  let (sphinxBytes, spamProof) = mixProto.extractProof(
    receivedBytes, "Intermediate/Exit"
  ).valueOr:
    error "Spam proof extraction failed", err = error
    return

  # Step 2: Deserialize and check replay
  let sphinxPacket = SphinxPacket.deserialize(sphinxBytes).valueOr:
    error "Sphinx deserialization failed", err = error
    mix_messages_error.inc(labelValues = ["Intermediate/Exit", "INVALID_SPHINX"])
    return

  var packetKey = mixProto.checkPacketKey(sphinxPacket).valueOr:
    return
  defer:
    packetKey.wipe()

  # Step 3: Verify spam proof
  # Only done after replay check passes to avoid wasting cycles on duplicates
  (await mixProto.verifyProof(sphinxBytes, spamProof, "Intermediate/Exit")).isOkOr:
    error "Spam protection verification failed", err = error
    return

  # The matched key's grace window can end while the proof is verified.
  if packetKey.rotating and not packetKey.match.key.isAccepted(Moment.now()):
    debug "Mix key expired before processing"
    mix_messages_error.inc(labelValues = ["Intermediate/Exit", "EXPIRED_KEY"])
    return

  # Step 4: Full Sphinx processing
  # Reuse the shared secret computed in step 2 to avoid duplicate EC multiplication
  var processedSP = mixProto.processWithKey(sphinxPacket, packetKey).valueOr:
    error "Failed to process Sphinx packet", err = error
    mix_messages_error.inc(labelValues = ["Intermediate/Exit", "INVALID_SPHINX"])
    return

  when defined(enable_mix_benchmarks):
    let metadata = Metadata.deserialize(metadataBytes)

  case processedSP.status
  of Exit:
    if not mixProto.countsHidden():
      mix_messages_recvd.inc(labelValues = ["Exit"])

    # This is the exit node, forward to destination
    let unpaddedMsg = removePadding(processedSP.messageChunk).valueOr:
      mixProto.countsHidden().countError("Exit", "INVALID_SPHINX"):
        error "Unpadding message failed", err = error
      return

    let deserialized = MixMessage.deserialize(unpaddedMsg).valueOr:
      mixProto.countsHidden().countError("Exit", "INVALID_SPHINX"):
        error "Deserialization failed", err = error
      return

    if isCoverTraffic(deserialized):
      let ct = mixProto.coverTraffic.valueOr:
        trace "Cover packet received (loop), discarding",
          peerId = mixProto.mixNodeInfo.peerId
        return
      # Not logged: each line would export the count of loop returns
      # (Mix Cover Traffic spec §9.2).
      ct.onCoverReceived()
      return

    if processedSP.destination == Hop():
      # Keep a local copy so unregistering concurrently only affects later
      # deliveries. A registered service owns the payload in its entirety;
      # the legacy SURB envelope is not interpreted on this path.
      let deliveryHandler = mixProto.deliveryHandlers.getOrDefault(deserialized.codec)
      if not deliveryHandler.isNil:
        await deliveryHandler(
          MixDelivery(service: deserialized.codec, payload: deserialized.message)
        )
        if not mixProto.countsHidden():
          mix_messages_forwarded.inc(labelValues = ["Exit"])
        return

    let (surbs, message) = extractSURBs(deserialized.message).valueOr:
      mixProto.countsHidden().countError("Exit", "INVALID_MSG_SURBS"):
        error "Extracting surbs from payload failed", err = error
      return

    if not mixProto.countsHidden():
      trace "Exit node - Received mix message",
        peerId = mixProto.mixNodeInfo.peerId, codec = deserialized.codec

    when defined(enable_mix_benchmarks):
      benchmarkLog "Exit",
        mixProto.switch.peerInfo.peerId,
        startTime,
        metadata,
        Opt.some(fromPeerId),
        Opt.none(PeerId)

    await mixProto.exitLayer.onMessage(
      deserialized.codec, message, processedSP.destination, surbs
    )

    if not mixProto.countsHidden():
      mix_messages_forwarded.inc(labelValues = ["Exit"])
  of Reply:
    if not mixProto.countsHidden():
      trace "# Reply", id = processedSP.id

    let rawReply = RawSurbReply(
      identifier: processedSP.id, encryptedPayload: move(processedSP.delta_prime)
    )

    # Keep a local copy so unregistering concurrently only affects subsequent
    # deliveries. A handler owns the reply only when it recognizes its id.
    let rawReplyHandler = mixProto.rawSurbReplyHandler
    if not rawReplyHandler.isNil and
        (await rawReplyHandler(rawReply)) == RawSurbReplyDisposition.Handled:
      return

    # No plug-in recognized this reply, so preserve the embedded connection path.
    # Expired credentials are invisible here even if no sweep has run yet.
    let connCred = mixProto.surbStore.get(rawReply.identifier).valueOr:
      mixProto.countSendError("Sender/Reply", "NO_CONN_FOUND")
      return

    let payload = recoverReply(connCred.credential, rawReply).valueOr:
      case error.kind
      of ReplyRecoveryErrorKind.SphinxRecoveryFailed:
        mixProto.countsHidden().countError("Reply", "INVALID_CREDS"):
          error "could not recover Sphinx reply",
            id = processedSP.id, err = error.message
      of ReplyRecoveryErrorKind.PayloadDecodingFailed:
        # Consume only this malformed reply; other SURBs are independent.
        mixProto.surbStore.release(processedSP.id)
        mixProto.countsHidden().countError("Reply", "INVALID_SPHINX"):
          error "could not decode reply payload",
            id = processedSP.id, err = error.message
      return

    # Each SURB is single-use; other blocks can still deliver their replies.
    mixProto.surbStore.release(processedSP.id)

    when defined(enable_mix_benchmarks):
      benchmarkLog "Reply",
        mixProto.switch.peerInfo.peerId,
        startTime,
        metadata,
        Opt.some(fromPeerId),
        Opt.none(PeerId)

    await connCred.incoming.put(payload)
  of Intermediate:
    if not mixProto.countsHidden():
      trace "Intermediate node processing",
        peerId = mixProto.mixNodeInfo.peerId, multiAddr = mixProto.mixNodeInfo.multiAddr
      mix_messages_recvd.inc(labelValues = ["Intermediate"])

    # Claim a slot from the forwarding share before the mixing delay
    # (Mix Cover Traffic spec §5.3).
    let claim = mixProto.claimForward().valueOr:
      mixProto.recordForwardDrop(error)
      return

    let actualDelay = mixProto.delayStrategy.generateForIntermediate(processedSP.delay)
    if not mixProto.countsHidden():
      trace "Computed delay", encodedDelay = processedSP.delay, actualDelay

    # Forward to next hop
    let nextHopBytes = processedSP.nextHop.get()

    let (nextPeerId, nextAddr) = bytesToMultiAddr(nextHopBytes).valueOr:
      trace "Failed to convert bytes to multiaddress", err = error
      mix_messages_error.inc(labelValues = ["Intermediate", "INVALID_DEST"])
      mixProto.returnSlot(claim)
      return

    when defined(enable_mix_benchmarks):
      benchmarkLog "Intermediate",
        mixProto.switch.peerInfo.peerId,
        startTime,
        metadata,
        Opt.some(fromPeerId),
        Opt.some(nextPeerId)

    # Per-hop spam protection: generate the fresh proof while the packet is
    # being held. When using SpamProtectionDelayStrategy (or similar) with
    # exponential delays, a lower sampling floor can be applied so this overlap
    # does not collapse short samples into a fixed processing-time spike.
    let proofGenStartTime = Moment.now()
    let delayFut = sleepAsync(actualDelay.toDuration)

    # proofGenTimeMs is captured at proof completion, inside the closure, so it
    # measures proof cost alone — not max(proof, delay) as after allFutures.
    var proofGenTimeMs: int64
    let proofGenFut = (
      proc(): Future[Result[tuple[packet: seq[byte], proofToken: seq[byte]], string]] {.
          async: (raises: [CancelledError])
      .} =
        let res = await mixProto.generateAndAppendProof(
          processedSP.serializedSphinxPacket, "Intermediate", hideErrors = false
        )
        proofGenTimeMs = (Moment.now() - proofGenStartTime).milliseconds
        return res
    )()

    defer:
      await cancelAndWait(proofGenFut, delayFut)
    try:
      await allFutures(proofGenFut, delayFut)
    except CancelledError as e:
      await mixProto.refundCancelledHold(claim, proofGenFut)
      raise e

    if mixProto.spamProtection.isSome and not mixProto.countsHidden() and
        proofGenTimeMs > actualDelay.int64:
      warn "Proof generation time exceeds sampled delay",
        proofGenTimeMs,
        sampledDelay = actualDelay,
        hint = "Increase the minimum delay floor or reduce proof generation time"

    let (outgoingPacket, proofToken) = (await proofGenFut).valueOr:
      # The slot stays claimed, as in `refundCancelledHold`.
      error "Failed to generate spam protection proof for next hop", err = error
      return

    # From here on, only a failed or cancelled first dial is refunded (see
    # `refundUnwritten`).
    let conn =
      try:
        await mixProto.getConn(nextPeerId, @[nextAddr], @[MixProtocolID])
      except DialFailedError as exc:
        # A dial that the stop ended is not a failure of the hop.
        if mixProto.started:
          error "Failed to dial next hop: ", err = exc.msg
          mix_messages_error.inc(labelValues = ["Intermediate", "DIAL_FAILED"])
        mixProto.refundUnwritten(claim, proofToken)
        return
      except CancelledError as e:
        mixProto.refundUnwritten(claim, proofToken)
        raise e

    try:
      when defined(enable_mix_benchmarks):
        await mixProto.writeLpWithRetry(
          conn, nextPeerId, @[nextAddr], @[MixProtocolID], metadataBytes
        )
      await mixProto.writeLpWithRetry(
        conn, nextPeerId, @[nextAddr], @[MixProtocolID], outgoingPacket
      )
      if not mixProto.countsHidden():
        mix_messages_forwarded.inc(labelValues = ["Intermediate"])
    except CancelledError as exc:
      raise exc
    except DialFailedError as exc:
      # A dial that the stop ended is not a failure of the hop.
      if mixProto.started:
        error "Failed to dial next hop: ", err = exc.msg
        mix_messages_error.inc(labelValues = ["Intermediate", "DIAL_FAILED"])
    except LPStreamError as exc:
      error "Failed to write to next hop: ", err = exc.msg
      mix_messages_error.inc(labelValues = ["Intermediate", "DIAL_FAILED"])
  of Duplicate:
    mix_messages_error.inc(labelValues = ["Intermediate/Exit", "DUPLICATE"])
  of ReplayCacheFull:
    mix_messages_error.inc(labelValues = ["Intermediate/Exit", "REPLAY_CACHE_FULL"])
  of InvalidMAC:
    mix_messages_error.inc(labelValues = ["Intermediate/Exit", "INVALID_MAC"])

proc proofSize(sp: Opt[SpamProtection]): int =
  ## Helper to get proof size from optional spam protection.
  ## Returns 0 if spam protection is None.
  let spamProtection = sp.valueOr:
    return 0
  return spamProtection.proofSize

proc runMixMessage(
    mixProto: MixProtocol,
    fromPeerId: PeerId,
    receivedBytes: sink seq[byte],
    metadataBytes: sink seq[byte],
) {.async: (raises: []).} =
  try:
    await mixProto.handleMixMessages(fromPeerId, receivedBytes, metadataBytes)
  except CancelledError:
    trace "Handling mix message cancelled", fromPeerId
  except LPStreamError as e:
    error "Error handling mix message", fromPeerId, err = e.msg

proc spawnMixMessage(
    mixProto: MixProtocol,
    fromPeerId: PeerId,
    receivedBytes: sink seq[byte],
    metadataBytes: sink seq[byte],
) =
  ## Spawns a handleMixMessages task, tracks its future in `ongoingMixMessages`,
  ## and removes it from the list when it finishes.
  if not mixProto.started:
    return
  let id = mixProto.nextMixMessageId
  mixProto.nextMixMessageId.inc()
  let fut = runMixMessage(mixProto, fromPeerId, receivedBytes, metadataBytes)
  mixProto.ongoingMixMessages[id] = fut
  fut.addCallback(
    proc(_: pointer) {.gcsafe, raises: [].} =
      mixProto.ongoingMixMessages.del(id)
  )

proc handleMixNodeConnection(
    mixProto: MixProtocol, conn: Connection
) {.async: (raises: [LPStreamError, CancelledError]).} =
  defer:
    await conn.close()

  while not conn.atEof:
    var metadataBytes = newSeqUninit[byte](0)
    when defined(enable_mix_benchmarks):
      metadataBytes = await conn.readLp(MetadataSize)

    # Calculate maximum wire packet size including spam protection proof
    let maxWireSize = PacketSize + mixProto.spamProtection.proofSize()
    let receivedBytes = await conn.readLp(maxWireSize)
    mixProto.spawnMixMessage(conn.peerId, receivedBytes, metadataBytes)

proc payloadCapacity(codec: string, envelopeSize: int): Result[int, string] =
  let capacity = DataSize - serializedLen(codec, 0) - envelopeSize
  if capacity < 0:
    return err("cannot encode messages for this codec")
  ok(capacity)

proc getMaxServicePayloadSize*(service: string): Result[int, string] =
  ## Maximum opaque payload accepted by the message-oriented send overloads.
  if service.len == 0:
    return err("Mix service must not be empty")
  payloadCapacity(service, 0)

proc getMaxMessageSizeForCodec*(
    codec: string, numberOfSurbs: uint8 = 0
): Result[int, string] =
  ## Computes the maximum payload size (in bytes) available for a message when encoded  
  ## with the given `codec`, optionally including space for the chosen number of surbs.  
  ## Returns an error if the codec + surb overhead exceeds the data capacity.  
  payloadCapacity(codec, SurbLenSize + int(numberOfSurbs) * SurbSize)

proc drawUsable(
    mixProto: MixProtocol, peerIds: var seq[PeerId], label: string
): Result[MixHop, string] {.gcsafe, raises: [].} =
  ## Draws peers from `peerIds` until the pool has a hop address for one, and
  ## removes each peer that it draws. So each peer that a path can use has the
  ## same chance, and a peer with no hop address keeps its mix key.
  ## If it runs out of peers, it counts a `LOW_MIX_POOL` error under `label`,
  ## unless the node hides those counts (`countsHidden`).
  while peerIds.len > 0:
    let index = ?cryptoRandomInt(mixProto.rng, peerIds.len)
    let peerId = peerIds[index]
    peerIds.del(index)
    let mixHop = mixProto.nodePool.getHop(peerId)
    if mixHop.isSome:
      return ok(mixHop.get())
  mixProto.countSendError(label, "LOW_MIX_POOL")
  err("Ran out of usable mix nodes")

proc drawHops(
    mixProto: MixProtocol, peerIds: openArray[PeerId], count: int, label: string
): Result[seq[MixHop], string] {.raises: [].} =
  ## Draws `count` usable pool members from `peerIds`, skipping backed off peers for
  ## the first hop only.
  var candidates = @peerIds
  # The backed off peers that the draw of the first hop skipped.
  var skipped: seq[PeerId]
  var hops: seq[MixHop]
  while hops.len < count:
    let mixHop = ?mixProto.drawUsable(candidates, label)
    if hops.len == 0:
      if mixProto.hopIsBackedOff(mixHop.info.peerId):
        skipped.add(mixHop.info.peerId)
        continue
      # Peers skipped for the first hop are fine as later hops.
      candidates.add(skipped)
    hops.add(mixHop)
  ok(hops)

type SurbBuild* = object
  surb*: SURB
  credential*: ReplyCredential
  dispatchBefore*: Opt[Moment]
    ## Send the packet carrying this SURB before the oldest path record is stale.
  replyTransitAllowance*: Opt[Duration]
    ## Budget for supply delivery and reply transit under the rotation configuration.
  replyHoldTime*: Opt[Duration]
    ## Maximum time a receiver may retain a freshly dispatched SURB.
  credentialsExpireAt*: Opt[Moment]
    ## When the reply credentials must be unrecoverable: G - D after obtaining
    ## the oldest record of the other hops on the SURB's return path (Mix Key
    ## Rotation spec §7), none without a key ring

method buildSurb*(
    mixProto: MixProtocol, id: SURBIdentifier, destPeerId: PeerId, exitPeerId: PeerId
): Result[SurbBuild, string] {.base, gcsafe, raises: [].} =
  var
    publicKeys: seq[FieldElement] = @[]
    hops: seq[Hop] = @[]
    delays: seq[Delay] = @[]
    pathPeerIds: seq[PeerId] = @[]

  # Remove exit and dest node from nodes to consider for surbs
  var poolPeerIds =
    mixProto.nodePool.peerIds().filterIt(it != exitPeerId and it != destPeerId)

  # The last hop of a reply path is this node, so the pool supplies only the others.
  if poolPeerIds.len < PathLength - 1:
    mixProto.countSendError("Entry/SURB", "LOW_MIX_POOL")
    return err(
      "Not enough mix nodes for a reply path (available=" & $poolPeerIds.len &
        ", needed=" & $(PathLength - 1) & ")"
    )

  # Draw the hops at random, and then add this node as the last hop.
  for i in 0 ..< PathLength:
    let (mixPubKey, multiAddrBytes, hopDelay) =
      if i < PathLength - 1:
        let mixHop = mixProto.drawUsable(poolPeerIds, "Entry/SURB").valueOr:
          return err(error)
        if not mixProto.countsHidden():
          debug "Selected mix node for surbs: ", indexInPath = i
        pathPeerIds.add(mixHop.info.peerId)
        (
          mixHop.info.mixPubKey,
          mixHop.addrBytes,
          mixProto.delayStrategy.generateForEntry(),
        )
      else:
        let selfAddrBytes = multiAddrToBytes(
          mixProto.mixNodeInfo.peerId, mixProto.mixNodeInfo.multiAddr
        ).valueOr:
          mixProto.countSendError("Entry/SURB", "INVALID_MIX_INFO")
          return err("failed to convert multiaddress to bytes: " & error)
        (?mixProto.ownMixPubKey(), selfAddrBytes, NoDelay) # No delay for last hop

    publicKeys.add(mixPubKey)

    hops.add(Hop.init(multiAddrBytes))

    delays.add(hopDelay)

  var created = ?createSURB(publicKeys, delays, hops, id, mixProto.rng)
  let ring = mixProto.keyRing.valueOr:
    return ok(SurbBuild(surb: move(created.surb), credential: move(created.credential)))
  # The packet carrying the SURB is sent before the oldest of these records goes
  # stale, and the SURB's keys remain accepted for surbLifetime after sending,
  # so every reply arrives by then: G - D after obtaining that record (Mix Key
  # Rotation spec §5, §7).
  ok(
    SurbBuild(
      surb: move(created.surb),
      credential: move(created.credential),
      dispatchBefore: mixProto.nodePool.staleAt(pathPeerIds),
      replyHoldTime: Opt.some(ring.config.surbHoldTime),
      replyTransitAllowance:
        Opt.some(ring.config.surbLifetime - ring.config.surbHoldTime),
      credentialsExpireAt: mixProto.nodePool.staleAt(pathPeerIds).map(
          proc(staleAt: Moment): Moment =
            staleAt + ring.config.surbLifetime
        ),
    )
  )

proc buildSurbs(
    mixProto: MixProtocol,
    incoming: AsyncQueue[seq[byte]],
    numSurbs: uint8,
    destPeerId: PeerId,
    exitPeerId: PeerId,
): Result[
    tuple[surbs: seq[SURB], session: Opt[SurbSession], dispatchBefore: Opt[Moment]],
    string,
] =
  ## `dispatchBefore` is the earliest of the SURBs' own.
  if numSurbs == 0:
    # Fire-and-forget send: no reply expected, so nothing to register.
    return ok((@[], Opt.none(SurbSession), Opt.none(Moment)))

  var response: seq[SURB]
  var dispatchBefore = Opt.none(Moment)
  let session = mixProto.surbStore.newSession()

  for _ in 0.uint8 ..< numSurbs:
    # Uniqueness rests on 128 bits of CSPRNG output, per spec Section 8.7.2
    # Step 2. No collision check: a repeat would mean the RNG has failed, which
    # compromises the SURB reply keys themselves, not just this index.
    var id: SURBIdentifier
    mixProto.rng.generate(id)

    var built = mixProto.buildSurb(id, destPeerId, exitPeerId).valueOr:
      # Release whatever this group already registered; a partially built
      # group can never receive a usable reply.
      session.release()
      return err(error)
    if built.credentialsExpireAt.isSome:
      session.igroup.expireBy(built.credentialsExpireAt.get())
    dispatchBefore = earliest(dispatchBefore, built.dispatchBefore)

    # The per-hop secrets move out of the SURB, and the store keeps the only
    # copy of the credentials, so none is left unwiped (Mix Key Rotation spec
    # §7). The reply key stays in the SURB for the exit.
    var creds = ConnCreds(
      igroup: session.igroup, incoming: incoming, credential: move(built.credential)
    )
    let added = mixProto.surbStore.add(id, move(creds))
    added.isOkOr:
      session.release()
      return err(error)

    response.add(built.surb)

  return ok((response, Opt.some(session), dispatchBefore))

proc prepareMsgWithSurbs(
    mixProto: MixProtocol,
    incoming: AsyncQueue[seq[byte]],
    msg: sink seq[byte],
    numSurbs: uint8 = 0,
    destPeerId: PeerId,
    exitPeerId: PeerId,
): Result[
    tuple[msg: seq[byte], session: Opt[SurbSession], dispatchBefore: Opt[Moment]],
    string,
] =
  let built = mixProto.buildSurbs(incoming, numSurbs, destPeerId, exitPeerId).valueOr:
    return err(error)
  let serialized = serializeMessageWithSURBs(msg, built.surbs).valueOr:
    built.session.get(nil).release()
    return err(error)
  ok((serialized, built.session, built.dispatchBefore))

type SendPacketLogType* = enum
  Entry
  Reply

type SendPacketLogConfig = object
  logType: SendPacketLogType
  when defined(enable_mix_benchmarks):
    startTime: Time
    metadata: Metadata

proc recordFirstHopFailure(
    mixProto: MixProtocol,
    label: string,
    peerId: PeerId,
    ownFirstHop: bool,
    failure: ref DialFailedError,
) {.raises: [].} =
  ## Count a failed dial of the first hop, and back off from a hop this node
  ## selected. A dial that the stop ended is not a failure of the hop.
  if not mixProto.started:
    return
  mixProto.countSendError(label, "SEND_FAILED")
  if ownFirstHop:
    mixProto.backOffHop(peerId, failure)

template benchmarkMetadata(metadata: untyped): seq[byte] =
  when defined(enable_mix_benchmarks):
    metadata
  else:
    newSeq[byte]()

proc writeFirstHop(
    mixProto: MixProtocol,
    peerId: PeerId,
    multiAddr: MultiAddress,
    packet: seq[byte],
    label: string,
    claim: Opt[SlotClaim],
    proofToken: seq[byte],
    ownFirstHop: bool,
    metadata: seq[byte],
): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
  ## Write a proved packet to its first hop, after a metadata frame (zeroed
  ## when empty) in benchmark builds.
  # Only a failed or cancelled first dial is refunded, not a retry's failed
  # redial (see `refundUnwritten`).
  let conn =
    try:
      await mixProto.getConn(peerId, @[multiAddr], @[MixProtocolID])
    except DialFailedError as exc:
      mixProto.recordFirstHopFailure(label, peerId, ownFirstHop, exc)
      mixProto.refundUnwritten(claim, proofToken)
      return err(fmt"Failed to dial to next hop ({peerId}, {multiAddr}): {exc.msg}")
    except CancelledError as e:
      mixProto.refundUnwritten(claim, proofToken)
      raise e

  try:
    when defined(enable_mix_benchmarks):
      let frame =
        if metadata.len > 0:
          metadata
        else:
          newSeq[byte](MetadataSize)
      await mixProto.writeLpWithRetry(
        conn, peerId, @[multiAddr], @[MixProtocolID], frame
      )
    await mixProto.writeLpWithRetry(
      conn, peerId, @[multiAddr], @[MixProtocolID], packet
    )
  except DialFailedError as exc:
    mixProto.recordFirstHopFailure(label, peerId, ownFirstHop, exc)
    return err(fmt"Failed to redial next hop ({peerId}, {multiAddr}): {exc.msg}")
  except LPStreamError as exc:
    mixProto.countSendError(label, "SEND_FAILED")
    return err(fmt"Failed to write to next hop ({peerId}, {multiAddr}): {exc.msg}")

  if not mixProto.countsHidden():
    mix_messages_forwarded.inc(labelValues = [label])
  ok()

proc sendPacket(
    mixProto: MixProtocol,
    peerId: PeerId,
    multiAddress: MultiAddress,
    sphinxPacket: SphinxPacket,
    claim: Opt[SlotClaim],
    logConfig: SendPacketLogConfig,
): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
  ## Send a SURB reply, or a local message on a node without cover traffic.
  ## `claim` is the forwarding slot of a reply.

  let label = $logConfig.logType
  let serialized = sphinxPacket.serialize()

  # mix.md §8.5.2 step 3.f, §8.7.3 step 3: hold before first-hop transmit (entry
  # and SURB replies), to break burst timing correlation.
  # Overlap proof generation with the hold, same as the intermediate path, so
  # spam-proof work does not stack on top of the sampled delay.
  let initialDelay = mixProto.delayStrategy.generateForSender()
  let proofGenStartTime = Moment.now()
  let delayFut = sleepAsync(initialDelay.toDuration)

  # proofGenTimeMs is captured at proof completion, inside the closure, so it
  # measures proof cost alone — not max(proof, delay) as after allFutures.
  var proofGenTimeMs: int64
  let proofGenFut = (
    proc(): Future[Result[tuple[packet: seq[byte], proofToken: seq[byte]], string]] {.
        async: (raises: [CancelledError])
    .} =
      let res = await mixProto.generateAndAppendProof(
        serialized, label, hideErrors = mixProto.countsHidden()
      )
      proofGenTimeMs = (Moment.now() - proofGenStartTime).milliseconds
      return res
  )()

  defer:
    await cancelAndWait(proofGenFut, delayFut)
  try:
    await allFutures(proofGenFut, delayFut)
  except CancelledError as e:
    await mixProto.refundCancelledHold(claim, proofGenFut)
    raise e

  if mixProto.spamProtection.isSome and not mixProto.countsHidden() and
      proofGenTimeMs > initialDelay.int64:
    warn "Proof generation time exceeds sampled sender delay",
      proofGenTimeMs,
      sampledDelay = initialDelay,
      hint = "Increase the minimum delay floor or reduce proof generation time"

  let (packetToSend, proofToken) = (await proofGenFut).valueOr:
    return err(error)

  when defined(enable_mix_benchmarks):
    if logConfig.logType == Entry:
      benchmarkLog "Sender",
        mixProto.switch.peerInfo.peerId,
        logConfig.startTime,
        logConfig.metadata,
        Opt.none(PeerId),
        Opt.some(peerId)

  let metadata = benchmarkMetadata(logConfig.metadata.serialize())

  # The SURB gives the first hop of a reply.
  # This node did not select it.
  return await mixProto.writeFirstHop(
    peerId,
    multiAddress,
    packetToSend,
    label,
    claim,
    proofToken,
    ownFirstHop = logConfig.logType == Entry,
    metadata = metadata,
  )

proc buildMessage(
    msg: sink seq[byte], codec: string
): Result[Message, (string, string)] =
  let
    mixMsg = MixMessage.init(move(msg), codec)
    serialized = mixMsg.serialize()

  let padded = addPadding(serialized).valueOr:
    return err(("message size exceeds maximum payload size", "INVALID_SIZE"))

  ok(padded)

type DestinationType* = enum
  ForwardAddr
  MixNode

## Represents the final target of a mixnet message.  
## contains the peer id and multiaddress of the destination node
## if the exit != destination  
type MixDestination* = object
  peerId: PeerId
  case kind: DestinationType
  of ForwardAddr:
    address: MultiAddress
  else:
    discard

proc `$`*(d: MixDestination): string =
  case d.kind
  of ForwardAddr:
    return "MixDestination[ForwardAddr](" & $d.address & "/p2p/" & $d.peerId & ")"
  of MixNode:
    return "MixDestination[MixNode](" & $d.peerId & ")"

proc exitNode*(T: typedesc[MixDestination], p: PeerId): T =
  T(kind: DestinationType.MixNode, peerId: p)

proc forwardToAddr*(T: typedesc[MixDestination], p: PeerId, address: MultiAddress): T =
  T(kind: DestinationType.ForwardAddr, peerId: p, address: address)

proc init*(T: typedesc[MixDestination], p: PeerId, address: MultiAddress): T =
  MixDestination.forwardToAddr(p, address)

proc createSurb*(
    mixProto: MixProtocol, destination: MixDestination
): Result[SurbBuild, string] =
  ## Create a reply block that returns to this Mix node. The destination is
  ## excluded from the independently selected return path. Move the credential
  ## into its owner and wipe it on use, by credentialsExpireAt when present,
  ## or on shutdown, whichever comes first.
  if destination.kind != MixNode:
    return err("SURBs require exit == destination")

  var id: SURBIdentifier
  mixProto.rng.generate(id)
  mixProto.buildSurb(id, destination.peerId, destination.peerId)

type PreparedLocal = object
  ## A locally originated packet, wrapped and ready for its first hop.
  sphinxPacket: SphinxPacket
  firstHopPeerId: PeerId
  firstHopAddr: MultiAddress
  session: Opt[SurbSession] ## Reply credentials registered for its SURBs
  recordsStaleAt: Opt[Moment]

proc prepareLocalPacket(
    mixProto: MixProtocol,
    incoming: AsyncQueue[seq[byte]],
    msg: sink seq[byte],
    codec: string,
    destination: MixDestination,
    numSurbs: uint8,
    useLegacySurbEnvelope: bool,
    destinationInfo: Opt[MixPubInfo],
): Result[PreparedLocal, string] {.raises: [].} =
  ## Selects a path, registers the reply credentials of its SURBs and wraps the
  ## message. On error no credentials stay registered.
  var
    publicKeys: seq[FieldElement] = @[]
    hop: seq[Hop] = @[]
    delays: seq[Delay] = @[]

  var candidates = mixProto.nodePool.peerIds()

  # The draw never picks the destination.
  let index = candidates.find(destination.peerId)
  if index != -1:
    candidates.del(index)

  # A destination that is a mix node is itself the last hop, so only the hops before
  # it are drawn.
  let lastHop =
    if destinationInfo.isSome:
      let info = destinationInfo.get()
      let mixHop = mixProto.nodePool.getHop(info).valueOr:
        mixProto.countSendError("Entry", "INVALID_DEST")
        return err("Explicit Mix destination has no usable address")
      Opt.some(mixHop)
    elif destination.kind == MixNode:
      let mixHop = mixProto.nodePool.getHop(destination.peerId).valueOr:
        mixProto.countSendError("Entry", "INVALID_DEST")
        return err(
          "Destination is not a mix node with a usable address and a current record"
        )
      Opt.some(mixHop)
    else:
      Opt.none(MixHop)
  let drawCount =
    if lastHop.isSome():
      PathLength - 1
    else:
      PathLength

  if candidates.len < drawCount:
    mixProto.countSendError("Entry", "LOW_MIX_POOL")
    return err(
      "Not enough mix nodes for a send (available=" & $candidates.len & ", needed=" &
        $drawCount & ")"
    )

  var pathHops = ?mixProto.drawHops(candidates, drawCount, "Entry")
  if lastHop.isSome:
    pathHops.add(lastHop.get())

  let nextHopPeerId = pathHops[0].info.peerId
  let nextHopAddr = pathHops[0].info.multiAddr
  let exitPeerId = pathHops[^1].info.peerId
  var pathStaleAt = Opt.none(Moment)
  for i, mixHop in pathHops:
    if not mixProto.countsHidden():
      debug "Selected mix node: ", indexInPath = i
    pathStaleAt = earliest(pathStaleAt, mixProto.nodePool.staleAt(mixHop.info.peerId))
    publicKeys.add(mixHop.info.mixPubKey)
    delays.add(
      if i != PathLength - 1:
        mixProto.delayStrategy.generateForEntry()
      else:
        NoDelay
    )
    hop.add(Hop.init(mixHop.addrBytes))

  # Encode destination
  let destHop =
    if destination.kind == ForwardAddr:
      let destAddrBytes = multiAddrToBytes(destination.peerId, destination.address).valueOr:
        mixProto.countSendError("Entry", "INVALID_DEST")
        return err(fmt"Failed to convert multiaddress to bytes: {error}")
      Hop.init(destAddrBytes)
    else:
      Hop()

  var prepared =
    if useLegacySurbEnvelope:
      mixProto.prepareMsgWithSurbs(
        incoming, move(msg), numSurbs, destination.peerId, exitPeerId
      ).valueOr:
        return err(fmt"Could not prepend SURBs: {error}")
    else:
      (msg: move(msg), session: Opt.none(SurbSession), dispatchBefore: Opt.none(Moment))

  let session = prepared.session

  let message = buildMessage(move(prepared.msg), codec).valueOr:
    session.get(nil).release()
    mixProto.countSendError("Entry", error[1])
    return err(fmt"Error building message: {error[0]}")

  let sphinxPacket = wrapInSphinxPacket(
    message, publicKeys, delays, hop, destHop, mixProto.rng
  ).valueOr:
    session.get(nil).release()
    mixProto.countSendError("Entry", "NON_RECOVERABLE")
    return err(fmt"Failed to wrap in sphinx packet: {error}")

  ok(
    PreparedLocal(
      sphinxPacket: sphinxPacket,
      firstHopPeerId: nextHopPeerId,
      firstHopAddr: nextHopAddr,
      session: session,
      # The oldest record on the forward path or on a SURB's return path.
      recordsStaleAt: earliest(pathStaleAt, prepared.dispatchBefore),
    )
  )

proc awaitTick(
    ct: CoverTraffic, sent: OriginationFuture
): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
  ## The result of an origination queued for a tick. A cancel withdraws it
  ## from the queue, unless a tick has taken it.
  try:
    return await sent
  except CancelledError as e:
    ct.withdraw(sent)
    raise e

proc sendLocal(
    mixProto: MixProtocol,
    incoming: AsyncQueue[seq[byte]],
    msg: sink seq[byte],
    codec: string,
    destination: MixDestination,
    numSurbs: uint8,
    useLegacySurbEnvelope: bool,
    destinationInfo: Opt[MixPubInfo] = Opt.none(MixPubInfo),
): Future[Result[Opt[SurbSession], string]] {.
    async: (raises: [CancelledError, LPStreamError])
.} =
  ## On success returns a handle to the reply credentials registered for this
  ## send (or `Opt.none` when `numSurbs == 0`), so the caller can release them
  ## promptly when its connection closes.
  if not mixProto.countsHidden():
    mix_messages_recvd.inc(labelValues = ["Entry"])
  let envelopeSize =
    if useLegacySurbEnvelope:
      SurbLenSize + int(numSurbs) * SurbSize
    else:
      0
  let capacity = payloadCapacity(codec, envelopeSize).valueOr:
    mixProto.countSendError("Entry", "INVALID_SIZE")
    return err(error)
  if msg.len > capacity:
    mixProto.countSendError("Entry", "INVALID_SIZE")
    return err(
      "message exceeds the codec and reply payload capacity, size: " & $msg.len &
        ", capacity: " & $capacity
    )

  when defined(enable_mix_benchmarks):
    # Assumes a fixed message layout whose first 16 bytes are the time at
    # origin and msgId
    let startTime = getTime()
    let metadata = Metadata.deserialize(msg)

  # A copy of the message builds the packet again if its records grow too old
  # while it waits for a tick (Mix Cover Traffic spec §5.1).
  let retained =
    if mixProto.coverTraffic.isSome and mixProto.keyRing.isSome:
      msg
    else:
      newSeq[byte]()
  # The caller gets the reply credentials only when the send completes, so a
  # failure or a cancellation releases them here.
  var session = Opt.none(SurbSession)
  var completed = false
  defer:
    if not completed:
      session.get(nil).release()
  var prepared: PreparedLocal
  mixProto.coverTraffic.withBuildGate:
    # Checked inside the gate, because the queue can fill, or the clock stop,
    # while a send waits for it.
    if mixProto.coverTraffic.isSome:
      ?mixProto.coverTraffic.get().checkAccepting()
    prepared = ?mixProto.prepareLocalPacket(
      incoming,
      move(msg),
      codec,
      destination,
      numSurbs,
      useLegacySurbEnvelope,
      destinationInfo,
    )
    session = prepared.session

  let ct = mixProto.coverTraffic.valueOr:
    var logConfig = SendPacketLogConfig(logType: Entry)
    when defined(enable_mix_benchmarks):
      logConfig.startTime = startTime
      logConfig.metadata = metadata
    ?(
      await mixProto.sendPacket(
        prepared.firstHopPeerId,
        prepared.firstHopAddr,
        prepared.sphinxPacket,
        Opt.none(SlotClaim),
        logConfig,
      )
    )
    completed = true
    return ok(session)

  proc toTickReady(prepared: PreparedLocal): ReadyPacket {.raises: [].} =
    var ready = ReadyPacket(
      packet: prepared.sphinxPacket.serialize(),
      firstHopPeerId: prepared.firstHopPeerId,
      firstHopAddr: prepared.firstHopAddr,
      recordsStaleAt: prepared.recordsStaleAt,
    )
    when defined(enable_mix_benchmarks):
      ready.benchmark =
        Opt.some(BenchmarkData(startTime: startTime, metadata: metadata))
    ready

  let rebuild =
    if mixProto.keyRing.isSome:
      Opt.some(
        RebuildProc(
          proc(): Result[ReadyPacket, string] {.raises: [].} =
            let fresh = ?mixProto.prepareLocalPacket(
              incoming, retained, codec, destination, numSurbs, useLegacySurbEnvelope,
              destinationInfo,
            )
            # The rebuilt packet carries new SURBs, so the reply keys stored
            # under the old identifiers go.
            session.get(nil).release()
            session = fresh.session
            ok(fresh.toTickReady())
        )
      )
    else:
      Opt.none(RebuildProc)
  let sent = ?ct.submit(prepared.toTickReady(), rebuild)
  ?(await ct.awaitTick(sent))
  completed = true
  return ok(session)

template awaitLocalSend(
    mixProto: MixProtocol, pending: typed, caller: string
): untyped =
  ## The result of `pending`, which is registered for `stop` to cancel. A send
  ## that the stop ends gives an error.
  block:
    let send = pending
    type SendResult = typeof(send.read())
    let id = mixProto.nextLocalSendId
    mixProto.nextLocalSendId.inc()
    mixProto.ongoingLocalSends[id] = FutureBase(send)
    let res =
      try:
        let sendRes = await send
        # `stop` fails each send still waiting for a tick.
        if sendRes.isErr and not mixProto.started and mixProto.coverTraffic.isSome:
          SendResult.err(caller & ": mix protocol has stopped")
        else:
          sendRes
      except CancelledError as exc:
        # `stop` cancels each pending send. The caller did not, so it gets an
        # error.
        if mixProto.started:
          raise exc
        SendResult.err(caller & ": mix protocol has stopped")
      finally:
        mixProto.ongoingLocalSends.del(id)
    res

proc sendInternal(
    mixProto: MixProtocol,
    incoming: AsyncQueue[seq[byte]],
    msg: sink seq[byte],
    codec: string,
    destination: MixDestination,
    numSurbs: uint8,
    useLegacySurbEnvelope: bool,
    destinationInfo: Opt[MixPubInfo] = Opt.none(MixPubInfo),
): Future[Result[Opt[SurbSession], string]] {.
    async: (raises: [CancelledError, LPStreamError])
.} =
  ## On success returns a handle to the reply credentials registered for this
  ## send (or `Opt.none` when `numSurbs == 0`), so the caller can release them
  ## promptly when its connection closes. A send that a protocol stop cancels
  ## returns an error.
  let caller = if useLegacySurbEnvelope: "anonymizeLocalProtocolSend" else: "send"
  if not mixProto.started:
    return err(caller & ": mix protocol is not running")
  let pending = mixProto.sendLocal(
    incoming,
    move(msg),
    codec,
    destination,
    numSurbs,
    useLegacySurbEnvelope,
    destinationInfo,
  )
  return mixProto.awaitLocalSend(pending, caller)

proc sendSurbReply*(
    mixProto: MixProtocol, surb: SURB, msg: sink seq[byte]
): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
  ## Sends `msg` along the path of `surb`. With cover traffic it takes a forwarding
  ## slot, and fails when none is left (Mix Cover Traffic spec §5.4).
  if not mixProto.started:
    return err("sendSurbReply: mix protocol is not running")
  let (peerId, multiAddr) = surb.hop.get().bytesToMultiAddr().valueOr:
      return err("could not obtain multiaddress from hop: " & $error)

  # Reply messages don't require an application codec: routing is determined by the SURB.
  let message = buildMessage(move(msg), "").valueOr:
    return err("could not build reply message: " & error[0])

  let claim = mixProto.claimForward().valueOr:
    return err("could not send reply: " & $error)
  var sphinxPacket: SphinxPacket
  try:
    mixProto.coverTraffic.withBuildGate:
      sphinxPacket = useSURB(surb, message)
  except CancelledError as e:
    # No proof has used the slot yet.
    mixProto.returnSlot(claim)
    raise e

  (
    await mixProto.sendPacket(
      peerId, multiAddr, sphinxPacket, claim, SendPacketLogConfig(logType: Reply)
    )
  ).isOkOr:
    return err("could not send reply: " & error)
  return ok()

proc anonymizeLocalProtocolSend*(
    mixProto: MixProtocol,
    incoming: AsyncQueue[seq[byte]],
    msg: sink seq[byte],
    codec: string,
    destination: MixDestination,
    numSurbs: uint8,
): Future[Result[Opt[SurbSession], string]] {.
    async: (raises: [CancelledError, LPStreamError])
.} =
  ## Legacy request/reply send. New message-oriented consumers should use
  ## `send`, supplying and owning their SURBs separately.
  await mixProto.sendInternal(incoming, move(msg), codec, destination, numSurbs, true)

proc send*(
    mixProto: MixProtocol,
    destination: MixDestination,
    service: string,
    payload: sink seq[byte],
): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
  ## Send one opaque payload to a service at a Mix destination. This operation
  ## creates no reply credentials and applies no legacy SURB envelope.
  if service.len == 0:
    return err("Mix service must not be empty")

  if destination.kind != MixNode:
    return err("Mix service delivery requires exit == destination")

  try:
    (await mixProto.sendInternal(nil, move(payload), service, destination, 0, false)).isOkOr:
      return err(error)
  except LPStreamError as exc:
    return err("could not send Mix service payload: " & exc.msg)

  ok()

proc send*(
    mixProto: MixProtocol,
    destination: MixPubInfo,
    service: string,
    payload: sink seq[byte],
): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
  ## Use the supplied address for the final hop. With key rotation enabled,
  ## the supplied Mix public key must match a locally unexpired pool record
  ## for the destination peer. With rotation disabled, the destination may
  ## be outside the pool. This send leaves the pool and peer store unchanged
  ## and excludes the destination when selecting the preceding hops.
  if service.len == 0:
    return err("Mix service must not be empty")
  discard multiAddrToBytes(destination.peerId, destination.multiAddr).valueOr:
    return err("Invalid explicit Mix destination address: " & error)
  try:
    (
      await mixProto.sendInternal(
        nil,
        move(payload),
        service,
        MixDestination.exitNode(destination.peerId),
        0,
        false,
        Opt.some(destination),
      )
    ).isOkOr:
      return err(error)
  except LPStreamError as exc:
    return err("could not send Mix service payload: " & exc.msg)
  ok()

proc sendWithSurb*(
    mixProto: MixProtocol, surb: sink SURB, payload: sink seq[byte]
): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
  ## Send one opaque payload through a caller-supplied SURB. The caller must
  ## treat the SURB as consumed once it invokes this operation, including when
  ## the result is an error.
  let pending = mixProto.sendSurbReply(surb, move(payload))
  return mixProto.awaitLocalSend(pending, "sendWithSurb")

proc selectRandomNodes(
    mixProto: MixProtocol, count: int, excludePeerIds: HashSet[PeerId]
): Result[seq[MixHop], string] {.raises: [].} =
  let available = mixProto.nodePool.peerIds().filterIt(it notin excludePeerIds)
  if available.len < count:
    mixProto.countSendError("Cover", "LOW_MIX_POOL")
    return err(
      "Not enough mix nodes in pool (available=" & $available.len & ", needed=" & $count &
        ")"
    )

  mixProto.drawHops(available, count, "Cover")

proc buildLoopPacket*(
    mixProto: MixProtocol
): Future[Result[ReadyPacket, string]] {.async: (raises: [CancelledError]).} =
  ## Build a loop packet without its proof: a path that returns to this node
  ## and a random payload (Mix Cover Traffic spec §4.1).
  let nodes = mixProto.selectRandomNodes(
    PathLength - 1, [mixProto.mixNodeInfo.peerId].toHashSet
  ).valueOr:
    return err(error)
  let recordsStaleAt = mixProto.nodePool.staleAt(nodes.mapIt(it.info.peerId))

  var
    publicKeys: seq[FieldElement] = @[]
    hops: seq[Hop] = @[]
    delays: seq[Delay] = @[]

  for node in nodes:
    publicKeys.add(node.info.mixPubKey)
    hops.add(Hop.init(node.addrBytes))
    delays.add(mixProto.delayStrategy.generateForEntry())

  let selfAddrBytes = multiAddrToBytes(
    mixProto.mixNodeInfo.peerId, mixProto.mixNodeInfo.multiAddr
  ).valueOr:
    return err("Failed to convert self multiaddress to bytes: " & error)
  publicKeys.add(?mixProto.ownMixPubKey())
  hops.add(Hop.init(selfAddrBytes))
  delays.add(NoDelay)

  # Identify cover packets at exit processing
  let maxMsgSize = getMaxMessageSizeForCodec(CoverTrafficCodec).valueOr:
    return err("Failed to get max message size for cover codec: " & error)
  var randomPayload = newSeq[byte](maxMsgSize)
  mixProto.rng.generate(randomPayload)

  let message = buildMessage(move(randomPayload), CoverTrafficCodec).valueOr:
    return err("Error building cover message: " & error[0])

  let sphinxPacket = wrapInSphinxPacket(
    message, publicKeys, delays, hops, Hop(), mixProto.rng
  ).valueOr:
    return err("Failed to wrap cover sphinx packet: " & error)

  let firstNode = nodes[0]
  return ok(
    ReadyPacket(
      packet: sphinxPacket.serialize(),
      firstHopPeerId: firstNode.info.peerId,
      firstHopAddr: firstNode.info.multiAddr,
      recordsStaleAt: recordsStaleAt,
    )
  )

proc sendCoverPacket*(
    mixProto: MixProtocol,
    peerId: PeerId,
    multiAddr: MultiAddress,
    packet: seq[byte],
    epoch: Opt[uint64] = Opt.none(uint64),
): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
  ## Prove a cover packet for `epoch` and write it to `peerId`. A node with cover
  ## traffic refuses it: it originates only on ticks (Mix Cover Traffic spec §5.1).
  if not mixProto.started:
    return err("sendCoverPacket: mix protocol is not running")
  if mixProto.coverTraffic.isSome:
    return err("sendCoverPacket: cover traffic sends every origination on a tick")
  let (proved, token) = (
    await mixProto.generateAndAppendProof(packet, "Cover", hideErrors = false, epoch)
  ).valueOr:
    return err(error)
  return await mixProto.writeFirstHop(
    peerId,
    multiAddr,
    proved,
    "Cover",
    Opt.none(SlotClaim),
    token,
    ownFirstHop = true,
    metadata = @[],
  )

when defined(enable_mix_benchmarks):
  proc tickMetadata(
      mixProto: MixProtocol, ready: ReadyPacket
  ): seq[byte] {.raises: [].} =
    ## Logs the real message a tick carries and returns its metadata. The log tells
    ## real ticks from loops, so benchmark builds must not run in a deployment.
    let benchmark = ready.benchmark.valueOr:
      return @[]
    benchmarkLog "Sender",
      mixProto.switch.peerInfo.peerId,
      benchmark.startTime,
      benchmark.metadata,
      Opt.none(PeerId),
      Opt.some(ready.firstHopPeerId)
    benchmark.metadata.serialize()

proc sendTickPacket(
    mixProto: MixProtocol, ready: ReadyPacket, proved: seq[byte]
): Future[SendOutcome] {.async: (raises: [CancelledError]).} =
  let metadata = benchmarkMetadata(mixProto.tickMetadata(ready))
  (
    await mixProto.writeFirstHop(
      ready.firstHopPeerId,
      ready.firstHopAddr,
      proved,
      "Origination",
      Opt.none(SlotClaim),
      proofToken = @[],
      ownFirstHop = true,
      metadata = metadata,
    )
  ).isOkOr:
    return NotSent
  return Sent

const CoverStopTimeout = 5.seconds
  ## How long a stop waits for cover traffic. A spam protection that ignores
  ## cancellation can hold a tick's proof, and with it the stop.

proc runCover(mixProto: MixProtocol, ct: CoverTraffic) {.async: (raises: []).} =
  ## Starts and stops `ct` until it runs exactly when the node is started and its
  ## membership is usable, checking again after each wait.
  while true:
    let wanted = mixProto.started and mixProto.membershipUsable()
    if wanted == mixProto.cover.running:
      return
    mixProto.cover.running = wanted
    if wanted:
      try:
        await ct.start()
      except CancelledError:
        mixProto.cover.running = false
        return
    else:
      await ct.stop()

proc driveCover(mixProto: MixProtocol) {.raises: [].} =
  ## Brings the cover traffic in line with the node and its membership. A run
  ## already in progress picks up the change after its current wait.
  let ct = mixProto.coverTraffic.valueOr:
    return
  if mixProto.cover.driving.isNil or mixProto.cover.driving.finished:
    mixProto.cover.driving = mixProto.runCover(ct)

proc followMembership(mixProto: MixProtocol) {.raises: [].} =
  ## Applies the rate limit of a usable membership to the slot pool, and starts
  ## or stops the cover traffic.
  let ct = mixProto.coverTraffic.valueOr:
    return
  let baseSlots = mixProto.cover.baseSlots.valueOr:
    return
  let membership = mixProto.spamProtection.get().membership()
  let usable = mixProto.membershipUsable()
  if usable:
    let totalSlots = membership.rateLimitOf()
    if mixProto.cover.limitApplied:
      ct.slotPool.setNextTotalSlots(totalSlots)
    else:
      # At once, because the pool has had no limit before.
      ct.slotPool.setTotalSlots(totalSlots)
      mixProto.cover.limitApplied = true
  elif membership.state == MixMembershipState.Ready:
    error "Membership rate limit is below baseSlots, not running as a mix node",
      rateLimit = membership.rateLimit, baseSlots
  elif mixProto.cover.usable != Opt.some(false):
    info "Membership is not usable, not running as a mix node",
      membership = membership.state
  if usable and mixProto.cover.usable != Opt.some(true):
    info "Membership is usable, running as a mix node", rateLimit = membership.rateLimit
  mixProto.cover.usable = Opt.some(usable)
  mixProto.driveCover()

method start*(mixProto: MixProtocol) {.async: (raises: [CancelledError]).} =
  await procCall LPProtocol(mixProto).start()
  if mixProto.keyRing.isSome():
    mixProto.keyRing.get().start()
  mixProto.tagManager.start()
  mixProto.surbStore.start()
  if mixProto.poolSizeLoop.isNil or mixProto.poolSizeLoop.finished:
    mixProto.poolSizeLoop = mixProto.runPoolSizeLoop()
  # The clock already runs when this returns, so a send right after it is
  # accepted. `join` keeps a cancelled start from cancelling the clock's.
  mixProto.driveCover()
  if not mixProto.cover.driving.isNil:
    await mixProto.cover.driving.join()

method stop*(mixProto: MixProtocol) {.async: (raises: []).} =
  ## Stop the cover traffic, cancel the hop dials, the pending sends and the
  ## in-flight handleMixMessages futures, retire the hop streams, then stop the
  ## `mix_pool_size` timer and the stores.
  mixProto.started = false
  mixProto.driveCover()
  if not mixProto.cover.driving.isNil:
    # The timeout ends the `join`, and leaves the cover traffic to stop later.
    if not await noCancel mixProto.cover.driving.join().withTimeout(CoverStopTimeout):
      warn "Cover traffic did not stop in time, leaving it to finish",
        timeout = CoverStopTimeout

  # The dials go first. A send that waits on its first dial then ends on its
  # dial failure path, which refunds it as `refundUnwritten` describes.
  # An entry of `dialing` is the future of a dial and the addresses of that dial.
  # The mapIt takes the futures, and the stop cancels them below.
  let dials = toSeq(mixProto.dialing.values).mapIt(it.dial)
  if dials.len > 0:
    await noCancel allFutures(dials.mapIt(it.cancelAndWait()))
  # A stream from a dial that completed during the stop is not in the pool.
  let dialed = dials.filterIt(it.completed()).mapIt(it.value)

  # Cancelling makes each send and each handler delete its own entry.
  let pending =
    toSeq(mixProto.ongoingLocalSends.values) &
    toSeq(mixProto.ongoingMixMessages.values).mapIt(FutureBase(it))
  mixProto.ongoingLocalSends.clear()
  mixProto.ongoingMixMessages.clear()
  if pending.len > 0:
    await noCancel allFutures(pending.mapIt(it.cancelAndWait()))

  let streams = toSeq(mixProto.connPool.values) & dialed
  mixProto.connPool.clear()
  if streams.len > 0:
    await noCancel allFutures(streams.mapIt(mixProto.retireHopStream(it)))

  if not mixProto.poolSizeLoop.isNil:
    await mixProto.poolSizeLoop.cancelAndWait()

  await mixProto.tagManager.stop()

  if mixProto.keyRing.isSome():
    await mixProto.keyRing.get().stop()

  await mixProto.surbStore.stop()
  mixProto.surbStore.clear()

proc attachCoverTraffic(mixProto: MixProtocol) {.raises: [].} =
  ## Wires the cover traffic, if any, to this protocol.
  let ct = mixProto.coverTraffic.valueOr:
    return
  ct.setLoopBuilder(
    proc(): Future[Result[ReadyPacket, string]] {.async: (raises: [CancelledError]).} =
      return await mixProto.buildLoopPacket()
  )
  ct.setProofGenerator(
    proc(
        packet: seq[byte], epoch: uint64
    ): Future[Result[seq[byte], string]] {.async: (raises: [CancelledError]).} =
      # Epoch 0 means that none has been announced yet, so the provider picks it.
      let proofEpoch =
        if epoch > 0:
          Opt.some(epoch)
        else:
          Opt.none(uint64)
      # The token is dropped: a tick refunds nothing once it has a proof. All ticks
      # share one label, so failure counts do not split real packets from loops.
      let (proved, _) = ?(
        await mixProto.generateAndAppendProof(
          packet, "Origination", hideErrors = false, proofEpoch
        )
      )
      return ok(proved)
  )
  ct.setPacketSender(
    proc(
        ready: ReadyPacket, proved: seq[byte]
    ): Future[SendOutcome] {.async: (raises: [CancelledError]).} =
      return await mixProto.sendTickPacket(ready, proved)
  )
  let spamProtection = mixProto.spamProtection.valueOr:
    return
  # A second epoch source would reset the slot pool inside an epoch of the DoS
  # protection and let it claim more than its shares.
  ct.useExternalEpochs()
  spamProtection.registerOnEpochChange(
    proc(epoch: uint64) {.gcsafe, raises: [].} =
      ct.onEpochChange(epoch)
  )

proc init*(
    mixProto: MixProtocol,
    mixNodeInfo: MixNodeInfo,
    switch: Switch,
    tagManager: TagManager = TagManager.new(),
    spamProtection: Opt[SpamProtection] = default(Opt[SpamProtection]),
    delayStrategy: Opt[DelayStrategy] = Opt.none(DelayStrategy),
    coverTraffic: Opt[CoverTraffic] = Opt.none(CoverTraffic),
    surbStore: SurbStore = nil,
    hopBackoff: Duration = DefaultHopBackoff,
    hopAddressPolicy: PeerAddressPolicy = defaultAddressPolicy,
    keyRing: Opt[MixKeyRing] = Opt.none(MixKeyRing),
    coverConf: Opt[CoverConf] = Opt.none(CoverConf),
) {.raises: [].} =
  ## Initialize a MixProtocol instance.
  ##
  ## A nil `surbStore` gets a default one, which with a `keyRing` purges every
  ## tenth of the SURB lifetime; a supplied store keeps its own purge interval.
  ## Defaulting to nil rather than `SurbStore.new()` keeps the constructor out
  ## of the parameter list, so callers do not need `surb_store`'s `new` in scope.
  ##
  ## With a `keyRing` the node rotates its mix key (Mix Key Rotation spec), and
  ## start and stop also start and stop the ring; stopping destroys its keys.
  ## Paths then use only nodes whose MixPubKeyBook entry was set within the
  ## rotation interval, so mix keys must come from discovery, not from
  ## configuration or the node's own storage. Without one it uses
  ## `mixNodeInfo.mixPrivKey` and `tagManager`.
  ##
  ## With `coverTraffic` every local message and loop packet leaves on a tick of
  ## its clock. With `coverConf` instead, init builds a clock that follows the
  ## membership: without a usable one, the node rejects its own sends, forwards
  ## and SURB replies (see `CoverConf`). A node that forwards traffic must
  ## configure one of them, and a node that only initiates should not (Mix Cover
  ## Traffic spec §5.1, §6).
  ##
  ## Mix node public keys should be populated via the nodePool after
  ## initialization using `mixProto.nodePool.add(mixPubInfo)`.
  ##
  ## `hopAddressPolicy` decides which of a pool member's addresses Mix can use as
  ## its hop address. This node leaves a pool member off every path it builds
  ## while the policy accepts none of its addresses. The default policy accepts
  ## any address, and so does a nil policy.
  ##
  ## The policy does not apply to the address of this node or to a destination
  ## address, because the library does not select these addresses. The host
  ## gives the address of this node in `mixNodeInfo` or with
  ## `setLocalMultiAddr`. The caller of a send gives the destination address.
  ## In each case the library has one address and no other address to use in
  ## its place. So the host makes sure that other nodes can dial the address
  ## of this node. If they cannot, no reply and no cover packet comes back to
  ## this node. A destination that is a mix node has no address from the
  ## caller. It is a pool member, so the policy applies to it.
  ##
  ## The policy also does not apply to an address that this node reads from
  ## the header of a packet that it forwards. The sender of that packet built
  ## the path.
  ##
  ## Default delay strategy is `ExponentialDelayStrategy` (mean 100 ms for both
  ## per-hop encoding and the sender pre-send hold, which `coverTraffic` applies
  ## to SURB replies only).
  ## When `spamProtection` is enabled the default is `SpamProtectionDelayStrategy`
  ## instead (same means, 100 ms delay floor) so proof generation time cannot
  ## dominate short sampled delays and set the send time.
  ##
  ## A first hop that fails a dial is not the first hop for `hopBackoff`.
  ##
  ## From `start` to `stop`, a timer sets `mix_pool_size` to the number of pool
  ## members that a path can use, once per `PoolSizeUpdateInterval`.

  doAssert not switch.rng.isNil, "Switch must have RNG initialized"

  var
    maxRecordAge = Opt.none(Duration)
    surbHoldTime = Opt.none(Duration)
    purgeInterval = DefaultSurbCredsPurgeInterval
  if keyRing.isSome():
    let ring = keyRing.get()
    maxRecordAge = Opt.some(ring.config.rotationInterval)
    surbHoldTime = Opt.some(ring.config.surbHoldTime)
    # The default store keeps expired credentials until its next purge, so they
    # outlive their expiry by at most a tenth of the SURB lifetime (Mix Key
    # Rotation spec §7).
    purgeInterval = min(purgeInterval, ring.config.surbLifetime div 10)

  let store =
    if surbStore.isNil:
      SurbStore.new(purgeInterval = purgeInterval)
    else:
      surbStore

  # Without a key ring, a SURB reply is only accepted while its replay tag is
  # still cached, so holding credentials longer than the tag TTL cannot buy
  # anything.
  doAssert store.ttl <= tagManager.tagTTL,
    "SURB credential TTL must not exceed the replay tag TTL"

  mixProto.mixNodeInfo = mixNodeInfo
  mixProto.hopBackoff = hopBackoff
  mixProto.hopDrainTimeout = HopStreamDrainTimeout
  mixProto.switch = switch
  mixProto.rng = switch.rng
  mixProto.relayPool = MixNodePool.new(switch.peerStore, hopAddressPolicy, maxRecordAge)
  mixProto.tagManager = tagManager
  mixProto.keyRing = keyRing
  mixProto.surbStore = store
  mixProto.deliveryHandlers = initTable[string, MixDeliveryHandler]()
  mixProto.destReadBehaviors = newTable[string, DestReadBehavior]()

  mixProto.spamProtection = spamProtection
  mixProto.delayStrategy = delayStrategy.valueOr:
    if spamProtection.isSome:
      DelayStrategy(SpamProtectionDelayStrategy.new(rng = switch.rng))
    else:
      DelayStrategy(ExponentialDelayStrategy.new(rng = switch.rng))

  doAssert coverTraffic.isNone or coverConf.isNone,
    "Pass either coverTraffic or coverConf"
  mixProto.coverTraffic = coverTraffic
  if coverConf.isSome:
    let conf = coverConf.get()
    doAssert spamProtection.isSome,
      "coverConf needs spam protection; without it, pass coverTraffic"
    let sp = spamProtection.get()
    # `R_node` follows from the membership, so the pool starts from `R_base`.
    mixProto.coverTraffic = Opt.some(
      CoverTraffic(
        PoissonRateCoverTraffic.new(
          totalSlots = conf.baseSlots,
          baseSlots = conf.baseSlots,
          epochDuration = sp.epochDuration,
          tickMean = conf.tickMean,
          queueLimit = conf.queueLimit,
          silentEpochTolerance = conf.silentEpochTolerance,
          rng = switch.rng,
        )
      )
    )
    mixProto.cover.baseSlots = Opt.some(conf.baseSlots)
  mixProto.attachCoverTraffic()
  if coverConf.isSome:
    spamProtection.get().registerOnMembershipChange(
      proc(_: MixMembership) {.gcsafe, raises: [].} =
        # The argument may be out of date: a callback that changes the membership
        # delivers the newer one first.
        mixProto.followMembership()
    )
    mixProto.followMembership()

  let onReplyDialer = proc(
      surb: SURB, message: seq[byte]
  ) {.async: (raises: [CancelledError]).} =
    # `message` is passed by value (the closure signature is fixed by
    # `ExitLayer.init`'s callback type). A full sink-through chain
    # would require updating the callback type in libp2p_mix.
    # For now: sendWithSurb() takes `sink seq[byte]` and `move()`s into
    # buildMessage internally — the optimization stops at this boundary.
    (await mixProto.sendWithSurb(surb, message)).isOkOr:
      if not mixProto.countsHidden():
        error "could not send reply", err = error

  mixProto.exitLayer = ExitLayer.init(
    switch,
    onReplyDialer,
    mixProto.destReadBehaviors,
    surbHoldTime,
    countsHidden = mixProto.countsHidden(),
  )
  if mixProto.countsHidden():
    mixProto.surbStore.hideCounts()
    mixProto.tagManager.hideCounts()

  mixProto.codecs = @[MixProtocolID]
  mixProto.handler = proc(
      conn: Connection, proto: string
  ) {.async: (raises: [CancelledError]).} =
    try:
      await mixProto.handleMixNodeConnection(conn)
    except LPStreamError as e:
      debug "Stream error", conn = conn, err = e.msg

proc new*(
    T: typedesc[MixProtocol],
    mixNodeInfo: MixNodeInfo,
    switch: Switch,
    tagManager: TagManager = TagManager.new(),
    spamProtection: Opt[SpamProtection] = default(Opt[SpamProtection]),
    delayStrategy: Opt[DelayStrategy] = Opt.none(DelayStrategy),
    coverTraffic: Opt[CoverTraffic] = Opt.none(CoverTraffic),
    surbStore: SurbStore = nil,
    hopBackoff: Duration = DefaultHopBackoff,
    hopAddressPolicy: PeerAddressPolicy = defaultAddressPolicy,
    keyRing: Opt[MixKeyRing] = Opt.none(MixKeyRing),
    coverConf: Opt[CoverConf] = Opt.none(CoverConf),
): T {.raises: [].} =
  ## Create a new MixProtocol instance.
  ##
  ## Mix node public keys should be populated via the nodePool after
  ## creation using `mixProto.nodePool.add(mixPubInfo)`.
  ##
  ## When `spamProtection` is enabled, callers should prefer
  ## `SpamProtectionDelayStrategy` to avoid timing correlation between proof
  ## generation and short exponential delays.
  let mixProto = new(T)
  mixProto.init(
    mixNodeInfo, switch, tagManager, spamProtection, delayStrategy, coverTraffic,
    surbStore, hopBackoff, hopAddressPolicy, keyRing, coverConf,
  )
  mixProto
