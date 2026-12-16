# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Pluggable cover traffic interface and strategies for the Mix Protocol.
##
## Cover traffic ensures sender unobservability by emitting dummy Sphinx packets
## at a constant rate, making it impossible for an observer to distinguish cover
## traffic from locally originated messages.
##
## See Mix Cover Traffic specification sections 3-7.

import std/[deques, sequtils, tables]
import chronicles, chronos, results, metrics
import libp2p/[multiaddress, peerid]
import libp2p/utils/heartbeat
import ./delay, ./mix_metrics, ./serialization
export delay

logScope:
  topics = "libp2p mix covertraffic"

# Callback types injected by MixProtocol to avoid circular dependency.
# CoverTraffic lives in a separate module and cannot import MixProtocol
# (that would create a circular import). The callbacks are the only way
# to break this cycle while letting CoverTraffic build and send packets
# through MixProtocol's infrastructure (nodePool, sphinx, spam protection).
type
  CoverPacketBuild* = object
    packet*: seq[byte]
    firstHopPeerId*: PeerId
    firstHopAddr*: MultiAddress
    proofToken*: seq[byte]
    recordsStaleAt*: Opt[Moment]

  BuildCoverPacketProc* = proc(epoch: uint64): Future[Result[CoverPacketBuild, string]] {.
    async: (raises: [CancelledError])
  .}
  CoverProofResult* = object
    packet*: seq[byte] ## The packet, with its proof appended if one was made
    proofToken*: seq[byte] ## Opaque token of that proof, empty if none

  GenerateAndAppendCoverProofProc* = proc(
    packet: seq[byte], epoch: uint64
  ): Future[Result[CoverProofResult, string]] {.async: (raises: [CancelledError]).}
    ## Generates and appends a cover proof when required, and returns its token.
    ## Providers that precompute proofs may return the packet unchanged, with no
    ## token.

  SendCoverPacketProc* = proc(
    peerId: PeerId, multiAddr: MultiAddress, packet: seq[byte], epoch: uint64
  ): Future[Result[void, string]] {.async: (raises: [CancelledError]).}

type
  CoverPacket* = object
    packet*: seq[byte]
    firstHopPeerId*: PeerId
    firstHopAddr*: MultiAddress
    proofToken*: seq[byte] ## Opaque token from spam protection proof generation
    recordsStaleAt*: Opt[Moment]
      ## When the oldest record of its hops' keys becomes too old to use, none
      ## without a key ring

  ClaimResult* = object
    success*: bool
    reclaimedToken*: seq[byte] ## Proof token from discarded cover packet (empty if none)

type SlotPool* = ref object
  ## Manages the R-slot budget per epoch. All traffic types (cover, local
  ## origination, forwarding) draw from the same pool.
  epoch*: uint64
  totalSlots: int
  coverQueue: Deque[CoverPacket]
  coverClaimed*: int
  nonCoverClaimed*: int

proc new*(T: typedesc[SlotPool], totalSlots: int): T =
  doAssert totalSlots > 0, "SlotPool totalSlots must be greater than zero"
  T(epoch: 0, totalSlots: totalSlots, coverQueue: initDeque[CoverPacket]())

proc beginEpoch*(pool: SlotPool, epoch: uint64) =
  ## Clear stale cover packets and refill slots for the new epoch.
  ## Precomputed packets from the previous epoch are discarded because
  ## their proofs belong to the old epoch.
  pool.epoch = epoch
  pool.coverQueue = initDeque[CoverPacket]()
  pool.coverClaimed = 0
  pool.nonCoverClaimed = 0

func availableSlots*(pool: SlotPool): int {.inline.} =
  pool.totalSlots - pool.coverClaimed - pool.nonCoverClaimed

func hasAvailableSlots*(pool: SlotPool): bool {.inline.} =
  pool.availableSlots > 0

proc claimSlotForCover*(pool: SlotPool): bool =
  if not pool.hasAvailableSlots():
    return false
  pool.coverClaimed += 1
  true

proc claimSlot*(pool: SlotPool): ClaimResult =
  ## Claim a slot for non-cover use. Free slots are taken first; a queued
  ## cover packet is discarded only when every remaining slot is already
  ## committed to the queue (Mix Cover Traffic spec §5.2). The discarded
  ## packet's proof token is returned for reuse.
  if not pool.hasAvailableSlots():
    return ClaimResult(success: false)

  var token: seq[byte]
  if pool.coverQueue.len > 0 and pool.availableSlots <= pool.coverQueue.len:
    let discarded = pool.coverQueue.popFirst()
    token = discarded.proofToken
  pool.nonCoverClaimed += 1
  ClaimResult(success: true, reclaimedToken: token)

proc unclaimSlot*(pool: SlotPool, claimEpoch: uint64) =
  ## Refund a non-cover slot for a packet that never reached the wire.
  ## Callers must ensure any proof generated for the packet is reclaimed
  ## alongside, so claimed slots stay in step with consumed proof messageIds.
  ## A claim from an earlier epoch died with that epoch's pool; refunding it
  ## would free a slot in the current epoch and allow R+1 packets.
  if pool.epoch == claimEpoch and pool.nonCoverClaimed > 0:
    pool.nonCoverClaimed -= 1

func totalSlots*(pool: SlotPool): int {.inline.} =
  pool.totalSlots

proc addPacket*(pool: SlotPool, pkt: CoverPacket): bool {.discardable.} =
  ## Enqueue a pre-built cover packet. Fails when no free slot remains to
  ## back it, preserving the invariant availableSlots >= queuedCount.
  if pool.availableSlots <= pool.coverQueue.len:
    return false
  pool.coverQueue.addLast(pkt)
  true

func queuedCount*(pool: SlotPool): int {.inline.} =
  pool.coverQueue.len

proc dequeue*(pool: SlotPool): Opt[CoverPacket] {.inline.} =
  if pool.coverQueue.len == 0:
    return Opt.none(CoverPacket)
  Opt.some(pool.coverQueue.popFirst())

type
  ValidateProofTokenProc* = proc(token: seq[byte]): bool {.gcsafe, raises: [].}
    ## Callback to check if a prebuilt proof is still valid (e.g., Merkle root
    ## still in the acceptable window). Returns true if valid, false if stale.

  ReclaimProofTokenProc* = proc(token: seq[byte]) {.gcsafe, raises: [].}
    ## Callback to return a proof token for reuse when a prebuilt cover packet
    ## is discarded (e.g., due to stale Merkle root).

  SampleSendDelayProc* = proc(): Delay {.gcsafe, raises: [].}
    ## Callback to sample the pre-send delay applied between claiming a cover
    ## emission and its first-hop write (Mix Cover Traffic spec §6.2). Without
    ## it, cover would be the only packet class departing exactly on the
    ## emission schedule.

  CoverTraffic* = ref object of RootObj
    ## Abstract base to allow alternate emission strategies (e.g. Poisson-Rate).
    ## MixProtocol injects packet building and sending via callback procs.
    slotPool*: SlotPool
    buildPacket: BuildCoverPacketProc
    generateAndAppendProof: GenerateAndAppendCoverProofProc
    sendPacket: SendCoverPacketProc
    validateProofToken: ValidateProofTokenProc
    reclaimProofToken: ReclaimProofTokenProc
    sampleSendDelay: SampleSendDelayProc

method pathLength*(ct: CoverTraffic): int {.base, gcsafe, raises: [].} =
  ## Existing strategies use three hops unless they configure another length.
  DefaultPathLength

method start*(ct: CoverTraffic) {.base, async: (raises: [CancelledError]).} =
  raiseAssert "start must be implemented by concrete cover traffic types"

method stop*(ct: CoverTraffic) {.base, async: (raises: []).} =
  raiseAssert "stop must be implemented by concrete cover traffic types"

method onEpochChange*(ct: CoverTraffic, epoch: uint64) {.base, gcsafe, raises: [].} =
  while ct.slotPool.coverQueue.len > 0:
    let packet = ct.slotPool.coverQueue.popFirst()
    if packet.proofToken.len > 0 and ct.reclaimProofToken != nil:
      ct.reclaimProofToken(packet.proofToken)
  ct.slotPool.beginEpoch(epoch)

method onCoverReceived*(ct: CoverTraffic) {.base, gcsafe, raises: [].} =
  ## Diagnostics hook when a cover packet loops back (Mix Cover Traffic spec §11.2).
  discard

proc setCoverPacketBuilder*(ct: CoverTraffic, builder: BuildCoverPacketProc) =
  ct.buildPacket = builder

proc setCoverProofGenerator*(
    ct: CoverTraffic, generator: GenerateAndAppendCoverProofProc
) =
  ct.generateAndAppendProof = generator

proc setProofTokenValidator*(ct: CoverTraffic, validator: ValidateProofTokenProc) =
  ct.validateProofToken = validator

proc setProofTokenReclaimer*(ct: CoverTraffic, reclaimer: ReclaimProofTokenProc) =
  ## A node with spam protection must set a reclaimer. Without one, a cover packet
  ## with a token keeps its slot when it is cancelled before its send.
  ct.reclaimProofToken = reclaimer

proc setCoverPacketSender*(ct: CoverTraffic, sender: SendCoverPacketProc) =
  ct.sendPacket = sender

proc setSendDelaySampler*(ct: CoverTraffic, sampler: SampleSendDelayProc) =
  ct.sampleSendDelay = sampler

proc generateAndAppendCoverProof(
    ct: CoverTraffic, packet: seq[byte], epoch: uint64
): Future[Result[CoverProofResult, string]] {.async: (raises: [CancelledError]).} =
  if ct.generateAndAppendProof.isNil:
    return ok(CoverProofResult(packet: packet))
  return await ct.generateAndAppendProof(packet, epoch)

proc reclaimProvedToken(ct: CoverTraffic, proved: Result[CoverProofResult, string]) =
  ## Reclaim the token of a proof made at transmission for a packet that is not sent.
  if proved.isOk and proved.get().proofToken.len > 0 and ct.reclaimProofToken != nil:
    ct.reclaimProofToken(proved.get().proofToken)

proc applySendDelay(ct: CoverTraffic) {.async: (raises: [CancelledError]).} =
  ## Pre-send hold before a cover transmission (Mix Cover Traffic spec §6.2).
  if ct.sampleSendDelay != nil:
    let delay = ct.sampleSendDelay()
    if delay > NoDelay:
      await sleepAsync(delay.toDuration)

proc heldAcrossEpochBoundary(ct: CoverTraffic, claimEpoch: uint64): bool =
  ## §6.2 discard rule: a packet whose pre-send hold crossed the epoch
  ## boundary claimed its slot from a pool that has since been discarded, so
  ## transmitting it would exceed the new epoch's budget.
  if ct.slotPool.epoch == claimEpoch:
    return false
  trace "Discarding cover packet held across epoch boundary"
  mix_cover_error.inc(labelValues = ["EPOCH_CROSSED"])
  true

const DefaultCoverRateFraction* = 0.7 ## The Logos Mixnet's f.

type CoverConf* = object
  ## Cover traffic that `MixProtocol` builds and runs while the membership of
  ## its spam protection is `Ready`. R is the membership's rate limit and P the
  ## spam protection's epoch.
  rateFraction*: float = DefaultCoverRateFraction
    ## f, the share of R that cover and its forwarding use.
  enablePrecomputation*: bool = true
    ## Whether to pre-build cover packets in batches within each epoch.
  precomputeBatchSize*: int = 0
    ## Packets per pre-computation batch (0 = auto: f * R / (1 + L) / 10).

type ConstantRateCoverTraffic* = ref object of CoverTraffic
  ## Emits cover packets at a fixed interval derived from
  ## `scaledSlots = max(1, floor(f * R))`, giving `((1 + L) * P) / scaledSlots`
  ## seconds (with a 1 ms lower bound), where f is the `cover_rate_fraction`.
  ## RECOMMENDED as the default strategy (Mix Cover Traffic spec §7.1).
  length: int
  emissionInterval: Duration
  epochDuration: Duration
  coverRateFraction: float
  precomputeTarget: int
  enablePrecomputation: bool
  precomputeBatchSize: int
  emissionLoop: Future[void]
  precomputeLoop: Future[void]
  epochTimerLoop: Future[void]
  pendingEmissions: Table[uint64, Future[void]]
    ## In-flight emitCoverPacket futures, cancelled on stop. Keyed so
    ## removal on completion is O(1).
  nextEmissionId: uint64
  emissionEpochEvent: AsyncEvent
  precomputeEpochEvent: AsyncEvent
  useInternalEpochTimer: bool
  running: bool

const MaxPendingCoverEmissions = 32

method pathLength*(ct: ConstantRateCoverTraffic): int {.gcsafe, raises: [].} =
  ct.length

proc new*(
    T: typedesc[ConstantRateCoverTraffic],
    totalSlots: int = 100,
    epochDuration: Duration = 60.seconds,
    coverRateFraction: float = 0.7,
    enablePrecomputation: bool = false,
    precomputeBatchSize: int = 0,
    useInternalEpochTimer: bool = true,
    pathLength: int = DefaultPathLength,
): T =
  ## Parameters:
  ##   totalSlots: R (rate limit budget per epoch)
  ##   epochDuration: P (epoch duration)
  ##   coverRateFraction: f ∈ (0.0, 1.0], scales the cover emission rate
  ##     relative to the maximum safe rate R / ((1+L) * P).
  ##     Default (0.7) reserves ~30% headroom for forwarding variance.
  ##   enablePrecomputation: whether to pre-build cover packets in batches
  ##   precomputeBatchSize: packets per batch (0 = auto: f * R / (1+L) / 10)
  ##   useInternalEpochTimer: false when SpamProtection provides OnEpochChange
  ##   pathLength: total loop hops including the origin; fixed at construction
  doAssert pathLength >= MinPathLength and pathLength <= MaxPathLength,
    "unsupported cover path length"
  doAssert totalSlots > 0, "totalSlots (R) must be positive"
  doAssert epochDuration > Duration.default, "epochDuration (P) must be positive"
  doAssert coverRateFraction > 0.0 and coverRateFraction <= 1.0,
    "coverRateFraction (f) must be in (0.0, 1.0]"
  doAssert precomputeBatchSize >= 0, "precomputeBatchSize must be non-negative"

  # Effective cover budget after `cover_rate_fraction` scaling: floor(f * R).
  # Clamped to at least 1 so very small f values don't produce a zero divisor.
  let scaledSlots = max(1, (totalSlots.float * coverRateFraction).int)

  # Time between consecutive cover emissions: ((1 + L) * P) / scaledSlots,
  # clamped to at least 1 ms to guard against overly tight scheduling for large R.
  # Approximates the continuous rate ((1 + L) * P) / (f * R); differs when
  # floor(f * R) < 1 or when f * R is non-integer.
  let emissionInterval =
    max(1.milliseconds, epochDuration * (1 + pathLength) div scaledSlots)

  # Expected cover emissions per epoch at equilibrium: scaledSlots / (1 + L),
  # clamped to at least 1 packet. The remaining slots in R are consumed by
  # forwarding and local origination. Approximates (f * R) / (1 + L) with
  # integer floor applied at each step.
  let precomputeTarget = max(1, scaledSlots div (1 + pathLength))

  # Default batch size = 10% of precomputeTarget (at least 1), so pre-computation
  # spreads across ~10 batches per epoch.
  let batchSize =
    if precomputeBatchSize > 0:
      precomputeBatchSize
    else:
      max(1, precomputeTarget div 10)

  T(
    length: pathLength,
    slotPool: SlotPool.new(totalSlots),
    emissionInterval: emissionInterval,
    epochDuration: epochDuration,
    coverRateFraction: coverRateFraction,
    precomputeTarget: precomputeTarget,
    enablePrecomputation: enablePrecomputation,
    precomputeBatchSize: batchSize,
    pendingEmissions: initTable[uint64, Future[void]](),
    emissionEpochEvent: newAsyncEvent(),
    precomputeEpochEvent: newAsyncEvent(),
    useInternalEpochTimer: useInternalEpochTimer,
    running: false,
  )

proc unclaimCoverSlot(ct: ConstantRateCoverTraffic) =
  ## Return a cover slot on build failure, or on a cancel before the send, so
  ## it can be retried within the same epoch. Send failures do NOT unclaim —
  ## the proof/messageId was already consumed and cannot be reused.
  if ct.slotPool.coverClaimed > 0:
    ct.slotPool.coverClaimed -= 1

proc refundCancelledCover(
    ct: ConstantRateCoverTraffic,
    claimEpoch: uint64,
    buildToken: seq[byte],
    proofGen: Future[Result[CoverProofResult, string]],
) {.async: (raises: []).} =
  ## Refund a cover packet that was cancelled before its send. A proof can still
  ## finish after the cancel, so this procedure cancels the proof generation and
  ## waits for it to end. The slot goes back in the epoch of its claim, and only
  ## when no message ID stays spent. With a reclaimer, the packet must have a
  ## token, which goes back too. With no reclaimer, the packet must have no token.
  await proofGen.cancelAndWait()
  var proofToken: seq[byte]
  if proofGen.completed():
    let proved = proofGen.value()
    if proved.isOk:
      proofToken = proved.get().proofToken
  let hasToken = buildToken.len > 0 or proofToken.len > 0
  if ct.reclaimProofToken != nil:
    for token in [buildToken, proofToken]:
      if token.len > 0:
        ct.reclaimProofToken(token)
  let refund =
    if ct.reclaimProofToken == nil:
      not hasToken
    else:
      hasToken
  if refund and ct.slotPool.epoch == claimEpoch:
    ct.unclaimCoverSlot()

proc buildAndSendOnDemand(
    ct: ConstantRateCoverTraffic, claimEpoch: uint64
) {.async: (raises: [CancelledError]).} =
  ## Build and send on demand after a stale prebuilt proof. The hold has elapsed.
  let built = (await ct.buildPacket(claimEpoch)).valueOr:
    # beginEpoch already reset coverClaimed when the epoch changed.
    if not ct.heldAcrossEpochBoundary(claimEpoch):
      trace "Failed to build cover packet", err = error
      mix_cover_error.inc(labelValues = ["BUILD_FAILED"])
      ct.unclaimCoverSlot()
    return
  let proofFut = ct.generateAndAppendCoverProof(built.packet, claimEpoch)
  try:
    await allFutures(proofFut)
  except CancelledError as e:
    await ct.refundCancelledCover(claimEpoch, built.proofToken, proofFut)
    raise e
  let provedRes = proofFut.value()
  if ct.heldAcrossEpochBoundary(claimEpoch):
    if built.proofToken.len > 0 and ct.reclaimProofToken != nil:
      ct.reclaimProofToken(built.proofToken)
    ct.reclaimProvedToken(provedRes)
    return
  if provedRes.isErr:
    debug "Failed to prove cover packet", err = provedRes.error
    mix_cover_error.inc(labelValues = ["SEND_FAILED"])
    return

  (
    await ct.sendPacket(
      built.firstHopPeerId, built.firstHopAddr, provedRes.get().packet, claimEpoch
    )
  ).isOkOr:
    debug "Failed to send cover packet", err = error
    mix_cover_error.inc(labelValues = ["SEND_FAILED"])
    return

  mix_cover_emitted.inc(labelValues = ["on_demand"])

proc buildOnDemandOverlapped(
    ct: ConstantRateCoverTraffic, claimEpoch: uint64
) {.async: (raises: [CancelledError]).} =
  ## Build and prove on demand while the pre-send hold elapses.
  let hold =
    if ct.sampleSendDelay != nil:
      let d = ct.sampleSendDelay()
      if d > NoDelay: d.toDuration else: ZeroDuration
    else:
      ZeroDuration
  let delayFut = sleepAsync(hold)
  let preparationStartTime = Moment.now()
  let buildFut = ct.buildPacket(claimEpoch)
  defer:
    await cancelAndWait(buildFut, delayFut)
  let builtRes = await buildFut

  if builtRes.isErr:
    try:
      await delayFut
    except CancelledError as e:
      if ct.slotPool.epoch == claimEpoch:
        ct.unclaimCoverSlot()
      raise e
    # beginEpoch already reset coverClaimed when the epoch changed.
    if not ct.heldAcrossEpochBoundary(claimEpoch):
      trace "Failed to build cover packet", err = builtRes.error
      mix_cover_error.inc(labelValues = ["BUILD_FAILED"])
      ct.unclaimCoverSlot()
    return

  let built = builtRes.get()
  var preparationTimeMs: int64
  let proofFut = (
    proc(): Future[Result[CoverProofResult, string]] {.
        async: (raises: [CancelledError])
    .} =
      let res = await ct.generateAndAppendCoverProof(built.packet, claimEpoch)
      preparationTimeMs = (Moment.now() - preparationStartTime).milliseconds
      return res
  )()
  defer:
    await proofFut.cancelAndWait()
  try:
    await allFutures(proofFut, delayFut)
  except CancelledError as e:
    await ct.refundCancelledCover(claimEpoch, built.proofToken, proofFut)
    raise e

  if hold > ZeroDuration and preparationTimeMs > hold.milliseconds:
    warn "Cover packet preparation time exceeds sampled sender delay",
      preparationTimeMs,
      sampledDelay = hold,
      hint = "Increase the minimum delay floor or reduce proof generation time"

  let provedRes = proofFut.value()
  if ct.heldAcrossEpochBoundary(claimEpoch):
    if built.proofToken.len > 0 and ct.reclaimProofToken != nil:
      ct.reclaimProofToken(built.proofToken)
    ct.reclaimProvedToken(provedRes)
    return

  if provedRes.isErr:
    debug "Failed to prove cover packet", err = provedRes.error
    mix_cover_error.inc(labelValues = ["SEND_FAILED"])
    return

  let sendRes = await ct.sendPacket(
    built.firstHopPeerId, built.firstHopAddr, provedRes.get().packet, claimEpoch
  )
  if sendRes.isErr:
    debug "Failed to send cover packet", err = sendRes.error
    mix_cover_error.inc(labelValues = ["SEND_FAILED"])
  else:
    mix_cover_emitted.inc(labelValues = ["on_demand"])

proc emitCoverPacket*(
    ct: ConstantRateCoverTraffic
) {.async: (raises: [CancelledError]).} =
  doAssert ct.buildPacket != nil, "buildPacket callback must be set before emitting"
  doAssert ct.sendPacket != nil, "sendPacket callback must be set before emitting"

  if ct.enablePrecomputation and ct.slotPool.queuedCount > 0:
    if not ct.slotPool.claimSlotForCover():
      mix_slot_claim_rejected.inc(labelValues = ["cover"])
      return
    let pktOpt = ct.slotPool.dequeue()
    if pktOpt.isSome:
      let pkt = pktOpt.get()
      let claimEpoch = ct.slotPool.epoch
      # A pre-built packet whose records became too old is rebuilt before it is
      # sent (Mix Key Rotation spec §5).
      if pkt.recordsStaleAt.isSome and Moment.now() > pkt.recordsStaleAt.get():
        trace "Prebuilt cover packet uses stale records, rebuilding on-demand"
        mix_cover_error.inc(labelValues = ["STALE_RECORDS"])
        if pkt.proofToken.len > 0 and ct.reclaimProofToken != nil:
          ct.reclaimProofToken(pkt.proofToken)
        await ct.buildOnDemandOverlapped(claimEpoch)
        return
      let delayFut = ct.applySendDelay()
      let proofFut = ct.generateAndAppendCoverProof(pkt.packet, claimEpoch)
      defer:
        await cancelAndWait(proofFut, delayFut)
      try:
        await allFutures(proofFut, delayFut)
      except CancelledError as e:
        await ct.refundCancelledCover(claimEpoch, pkt.proofToken, proofFut)
        raise e

      let provedRes = proofFut.value()
      if ct.heldAcrossEpochBoundary(claimEpoch):
        if pkt.proofToken.len > 0 and ct.reclaimProofToken != nil:
          ct.reclaimProofToken(pkt.proofToken)
        ct.reclaimProvedToken(provedRes)
        return

      if provedRes.isErr:
        debug "Failed to prove pre-built cover packet", err = provedRes.error
        mix_cover_error.inc(labelValues = ["SEND_FAILED"])
        return

      # Validate after the hold so the proof staleness window stays minimal.
      if ct.validateProofToken != nil and pkt.proofToken.len > 0 and
          not ct.validateProofToken(pkt.proofToken):
        trace "Prebuilt cover packet has stale proof, rebuilding on-demand"
        mix_cover_error.inc(labelValues = ["STALE_PROOF"])
        if ct.reclaimProofToken != nil:
          ct.reclaimProofToken(pkt.proofToken)
        ct.reclaimProvedToken(provedRes)
        await ct.buildAndSendOnDemand(claimEpoch)
        return

      (
        await ct.sendPacket(
          pkt.firstHopPeerId, pkt.firstHopAddr, provedRes.get().packet, claimEpoch
        )
      ).isOkOr:
        debug "Failed to send pre-built cover packet", err = error
        mix_cover_error.inc(labelValues = ["SEND_FAILED"])
        return
      mix_cover_emitted.inc(labelValues = ["prebuilt"])
      return

  if ct.slotPool.claimSlotForCover():
    let claimEpoch = ct.slotPool.epoch
    await ct.buildOnDemandOverlapped(claimEpoch)

proc runEmissionLoop(
    ct: ConstantRateCoverTraffic
) {.async: (raises: [CancelledError]).} =
  var nextTick = Moment.now() + ct.emissionInterval
  while ct.running:
    if not ct.slotPool.hasAvailableSlots():
      ct.emissionEpochEvent.clear()
      await ct.emissionEpochEvent.wait()
      nextTick = Moment.now()

    let now = Moment.now()
    if now < nextTick:
      await sleepAsync(nextTick - now)

    # Run the emission (§6.2 hold included) without awaiting it, so a hold
    # longer than the interval cannot compress the gap between consecutive
    # transmits down to the hold itself.
    if ct.pendingEmissions.len < MaxPendingCoverEmissions:
      let id = ct.nextEmissionId
      ct.nextEmissionId.inc()
      let fut = ct.emitCoverPacket()
      ct.pendingEmissions[id] = fut
      fut.addCallback(
        proc(_: pointer) {.gcsafe, raises: [].} =
          ct.pendingEmissions.del(id)
      )
    else:
      mix_cover_error.inc(labelValues = ["PENDING_LIMIT"])
    nextTick = nextTick + ct.emissionInterval

proc runPrecomputeLoop(
    ct: ConstantRateCoverTraffic
) {.async: (raises: [CancelledError]).} =
  ## Builds cover packets in batches and adds them to the coverQueue for the
  ## current epoch (same-epoch precomputation).
  ##
  ## Packets are built with proofs for the current epoch so their proof tokens
  ## can be reclaimed if the packet is discarded before sending.
  while ct.running:
    let currentEpoch = ct.slotPool.epoch
    let targetCount = ct.precomputeTarget
    var built = 0

    while built + ct.slotPool.queuedCount < targetCount and ct.running:
      if ct.slotPool.epoch != currentEpoch:
        trace "Epoch changed during pre-computation, aborting",
          startedEpoch = currentEpoch, currentEpoch = ct.slotPool.epoch
        break

      let batchEnd =
        min(built + ct.precomputeBatchSize, targetCount - ct.slotPool.queuedCount)
      var batchFailed = false
      while built < batchEnd:
        let coverBuild = (await ct.buildPacket(currentEpoch)).valueOr:
          debug "Pre-computation: failed to build cover packet", err = error
          mix_cover_error.inc(labelValues = ["BUILD_FAILED"])
          batchFailed = true
          break
        if not ct.running or ct.slotPool.epoch != currentEpoch:
          if ct.reclaimProofToken != nil and coverBuild.proofToken.len > 0:
            ct.reclaimProofToken(coverBuild.proofToken)
          break
        let added = ct.slotPool.addPacket(
          CoverPacket(
            packet: coverBuild.packet,
            firstHopPeerId: coverBuild.firstHopPeerId,
            firstHopAddr: coverBuild.firstHopAddr,
            proofToken: coverBuild.proofToken,
            recordsStaleAt: coverBuild.recordsStaleAt,
          )
        )
        if not added:
          trace "No free slot to back pre-built cover packet, pausing pre-computation"
          if ct.reclaimProofToken != nil and coverBuild.proofToken.len > 0:
            ct.reclaimProofToken(coverBuild.proofToken)
          batchFailed = true
          break
        built += 1
        mix_cover_precomputed.inc()
        # Yield per packet so other async tasks can proceed
        await sleepAsync(1.milliseconds)

      if batchFailed:
        break

      # Longer yield between batches
      await sleepAsync(10.milliseconds)

    trace "Pre-computation complete", epoch = currentEpoch, totalBuilt = built

    # If epoch changed during precomputation, the event was already fired
    # (via onEpochChange → fire). Don't clear+wait or we'd skip an epoch.
    if ct.slotPool.epoch != currentEpoch:
      continue

    ct.precomputeEpochEvent.clear()
    await ct.precomputeEpochEvent.wait()

proc runEpochTimer(ct: ConstantRateCoverTraffic) {.async: (raises: [CancelledError]).} =
  ## Fallback epoch timer when no SpamProtection provides OnEpochChange.
  var epochCounter: uint64 = 0
  heartbeat "Cover traffic epoch timer", ct.epochDuration, sleepFirst = true:
    epochCounter += 1
    ct.onEpochChange(epochCounter)

method onEpochChange*(
    ct: ConstantRateCoverTraffic, epoch: uint64
) {.gcsafe, raises: [].} =
  procCall CoverTraffic(ct).onEpochChange(epoch)
  ct.emissionEpochEvent.fire()
  ct.precomputeEpochEvent.fire()

method start*(ct: ConstantRateCoverTraffic) {.async: (raises: [CancelledError]).} =
  if ct.running:
    return

  doAssert ct.buildPacket != nil, "buildPacket callback must be set before start"
  doAssert ct.sendPacket != nil, "sendPacket callback must be set before start"

  ct.running = true

  ct.emissionLoop = ct.runEmissionLoop()

  if ct.enablePrecomputation:
    ct.precomputeLoop = ct.runPrecomputeLoop()

  if ct.useInternalEpochTimer:
    ct.epochTimerLoop = ct.runEpochTimer()

  debug "Cover traffic started",
    interval = ct.emissionInterval,
    precomputation = ct.enablePrecomputation,
    internalEpochTimer = ct.useInternalEpochTimer

proc cancelIfNotNil(fut: Future[void]) {.async: (raises: []).} =
  if not fut.isNil:
    await fut.cancelAndWait()

method stop*(ct: ConstantRateCoverTraffic) {.async: (raises: []).} =
  if not ct.running:
    return
  ct.running = false
  await cancelIfNotNil(ct.emissionLoop)
  await cancelIfNotNil(ct.precomputeLoop)
  await cancelIfNotNil(ct.epochTimerLoop)
  ct.emissionLoop = nil
  ct.precomputeLoop = nil
  ct.epochTimerLoop = nil
  let pending = toSeq(ct.pendingEmissions.values)
  ct.pendingEmissions.clear()
  if pending.len > 0:
    await noCancel allFutures(pending.mapIt(it.cancelAndWait()))
  trace "Cover traffic stopped"

func emissionInterval*(ct: ConstantRateCoverTraffic): Duration =
  ct.emissionInterval

func precomputeBatchSize*(ct: ConstantRateCoverTraffic): int =
  ct.precomputeBatchSize

func enablePrecomputation*(ct: ConstantRateCoverTraffic): bool =
  ct.enablePrecomputation

func coverRateFraction*(ct: ConstantRateCoverTraffic): float =
  ct.coverRateFraction

func isRunning*(ct: ConstantRateCoverTraffic): bool =
  ct.running

func pendingEmissionCount*(ct: ConstantRateCoverTraffic): int =
  ct.pendingEmissions.len
