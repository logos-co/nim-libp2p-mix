# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Pluggable cover traffic interface and the Poisson-rate emission strategy:
## every locally originated message and loop packet leaves the node on a tick of
## a clock that does not depend on its traffic. SURB replies and forwarded
## packets are sent outside the clock.
##
## Spec: https://lip.logos.co/anoncomms/raw/mix-cover-traffic.html
## Section references of the form `§N` point there.

import std/[deques, math, tables]
import chronicles, chronos, results
import libp2p/[multiaddress, peerid]
import libp2p/crypto/crypto
import libp2p/utils/heartbeat
import ./sphinx

when defined(enable_mix_benchmarks):
  from std/times import Time
  import ./benchmark

logScope:
  topics = "libp2p mix covertraffic"

when defined(enable_mix_benchmarks):
  type BenchmarkData* = object
    ## When a real message was submitted, and its benchmark metadata.
    startTime*: Time
    metadata*: Metadata

type
  SlotKind* = enum
    Tick ## A tick of the origination clock (§4.2 `TICK`)
    Forward ## A packet forwarded as an intermediary, or a SURB reply (§4.2 `FORWARD`)

  SlotClaim* = object ## A slot claimed from the slot pool in `epoch`.
    kind: SlotKind
    epoch: uint64

  ReadyPacket* = object
    ## A built packet waiting for the tick that carries it (§4.1, §5.2).
    packet*: seq[byte] ## Serialized Sphinx packet, without its DoS protection proof
    firstHopPeerId*: PeerId
    firstHopAddr*: MultiAddress
    recordsStaleAt*: Opt[Moment]
      ## When the oldest record it was built from becomes older than the
      ## rotation interval, none without a key ring
    when defined(enable_mix_benchmarks):
      benchmark*: Opt[BenchmarkData] ## None for a loop packet

  # Callbacks avoid an import cycle.
  BuildLoopProc* =
    proc(): Future[Result[ReadyPacket, string]] {.async: (raises: [CancelledError]).}
    ## Builds a loop packet. Failures are not logged or counted, because their
    ## count depends on the node's real traffic (§9.2).

  RebuildProc* = proc(): Result[ReadyPacket, string] {.gcsafe, raises: [].}
    ## Builds a queued origination again from fresh records. It cannot suspend,
    ## so no tick takes the origination meanwhile.

  GenerateAndAppendProofProc* = proc(
    packet: seq[byte], epoch: uint64
  ): Future[Result[seq[byte], string]] {.async: (raises: [CancelledError]).}
    ## Appends to `packet` a proof made for `epoch`, the epoch of the tick's slot.
    ## `epoch` is 0 until one has been announced.

  SendOutcome* = enum
    NotSent ## The packet may not have reached its first hop
    Sent

  SendPacketProc* = proc(ready: ReadyPacket, proved: seq[byte]): Future[SendOutcome] {.
    async: (raises: [CancelledError])
  .} ## Writes `proved`, the packet of `ready` with its proof, to its first hop.

func earliest*(a, b: Opt[Moment]): Opt[Moment] {.raises: [].} =
  ## The earlier of two optional moments, or the one that is set.
  let first = a.valueOr:
    return b
  let second = b.valueOr:
    return a
  Opt.some(min(first, second))

type SlotPool* = ref object
  ## The epoch's `R_node` rate-limit slots (§4.2). Ticks are counted apart from
  ## forwards and SURB replies, each against its share.
  epoch: uint64
  originationShare: int
  forwardingShare: int
  nextForwardingShare: int ## Takes effect at the next `resetEpoch`
  ticksClaimed: int
  forwardsClaimed: int

func originationShareFor*(baseSlots: int): int {.raises: [].} =
  ## `floor(baseSlots / PathLength)`, the origination share of every node (§3).
  doAssert baseSlots >= PathLength,
    "baseSlots (" & $baseSlots & ") must be >= PathLength (" & $PathLength & ")"
  baseSlots div PathLength

func forwardingShareOf(totalSlots, originationShare: int): int {.raises: [].} =
  doAssert originationShare > 0 and originationShare <= totalSlots,
    "originationShare (" & $originationShare & ") must be in [1, totalSlots] ([1, " &
      $totalSlots & "])"
  totalSlots - originationShare

proc new*(
    T: typedesc[SlotPool], totalSlots: int, originationShare: int
): T {.raises: [].} =
  let forwardingShare = forwardingShareOf(totalSlots, originationShare)
  T(
    originationShare: originationShare,
    forwardingShare: forwardingShare,
    nextForwardingShare: forwardingShare,
  )

func totalSlots*(pool: SlotPool): int {.raises: [].} =
  ## `R_node` in the current epoch.
  pool.originationShare + pool.forwardingShare

proc setNextTotalSlots*(pool: SlotPool, totalSlots: int) {.raises: [].} =
  ## Changes `R_node` from the next epoch on. Only the forwarding share follows
  ## it.
  pool.nextForwardingShare = forwardingShareOf(totalSlots, pool.originationShare)

proc setTotalSlots*(pool: SlotPool, totalSlots: int) {.raises: [].} =
  ## Changes `R_node` at once, for a pool with no forwarding slot claimed yet.
  pool.setNextTotalSlots(totalSlots)
  pool.forwardingShare = pool.nextForwardingShare

proc resetEpoch*(pool: SlotPool, epoch: uint64) {.raises: [].} =
  ## Sets both claim counts to zero for a new epoch (§4.3). Ignores an epoch not
  ## after the current one, which would refill used slots.
  if epoch <= pool.epoch:
    return
  pool.epoch = epoch
  pool.forwardingShare = pool.nextForwardingShare
  pool.ticksClaimed = 0
  pool.forwardsClaimed = 0

proc claimSlot*(pool: SlotPool, kind: SlotKind): Opt[SlotClaim] {.raises: [].} =
  ## A slot of `kind`, or none when the share of that kind is used up.
  case kind
  of Tick:
    if pool.ticksClaimed >= pool.originationShare:
      return Opt.none(SlotClaim)
    pool.ticksClaimed += 1
  of Forward:
    if pool.forwardsClaimed >= pool.forwardingShare:
      return Opt.none(SlotClaim)
    pool.forwardsClaimed += 1
  Opt.some(SlotClaim(kind: kind, epoch: pool.epoch))

func epoch*(pool: SlotPool): uint64 {.raises: [].} =
  pool.epoch

func isCurrent*(pool: SlotPool, claim: SlotClaim): bool {.raises: [].} =
  pool.epoch == claim.epoch

proc returnSlot*(pool: SlotPool, claim: SlotClaim) {.raises: [].} =
  ## Returns the slot of a packet that was never written. Ignores a claim from
  ## an earlier epoch, which counted against that epoch's share.
  if not pool.isCurrent(claim):
    return
  case claim.kind
  of Tick:
    pool.ticksClaimed -= 1
  of Forward:
    pool.forwardsClaimed -= 1

func availableSlots*(pool: SlotPool, kind: SlotKind): int {.raises: [].} =
  ## Slots of `kind` left in the epoch. May be exported (§9.2), since forwards
  ## and SURB replies share the `Forward` slots.
  case kind
  of Tick:
    pool.originationShare - pool.ticksClaimed
  of Forward:
    pool.forwardingShare - pool.forwardsClaimed

type
  OriginationFuture* = Future[Result[void, string]].Raising([CancelledError])
    ## Completes when the origination has left on a tick, or failed to.

  CoverTraffic* = ref object of RootObj
    ## Abstract base to allow alternate emission strategies. Builds, proves
    ## and sends packets through the callbacks set on it.
    slotPool*: SlotPool
    buildLoop: BuildLoopProc
    generateAndAppendProof: GenerateAndAppendProofProc
    sendPacket: SendPacketProc
    buildGate: AsyncSemaphore ## Held by one packet build at a time

method start*(ct: CoverTraffic) {.base, async: (raises: [CancelledError]).} =
  raiseAssert "start must be implemented by concrete cover traffic types"

method stop*(ct: CoverTraffic) {.base, async: (raises: []).} =
  raiseAssert "stop must be implemented by concrete cover traffic types"

method onEpochChange*(ct: CoverTraffic, epoch: uint64) {.base, gcsafe, raises: [].} =
  ct.slotPool.resetEpoch(epoch)

method onCoverReceived*(ct: CoverTraffic) {.base, gcsafe, raises: [].} =
  ## Called when a loop packet returns (§4.4). An override must not export the
  ## count of returns (§9.2).
  discard

method useExternalEpochs*(ct: CoverTraffic) {.base, gcsafe, raises: [].} =
  ## Takes epoch changes only through `onEpochChange`, with no local timer. Call
  ## it before `start`.
  discard

method checkAccepting*(
    ct: CoverTraffic
): Result[void, string] {.base, gcsafe, raises: [].} =
  ## The error `submit` would give any origination now, so a caller can check
  ## before it builds one. A strategy that rejects originations overrides it.
  ok()

method submit*(
    ct: CoverTraffic,
    ready: ReadyPacket,
    rebuild: Opt[RebuildProc] = Opt.none(RebuildProc),
): Result[OriginationFuture, string] {.base, gcsafe, raises: [].} =
  ## Queues a built origination for a tick (§5.2). `rebuild` renews it if its
  ## records grow too old while it waits; without one, it then fails.
  err("cover traffic strategy does not accept originations")

method withdraw*(
    ct: CoverTraffic, sent: OriginationFuture
) {.base, gcsafe, raises: [].} =
  ## Removes the queued origination that `sent` belongs to, if no tick has
  ## taken it yet.
  discard

proc setLoopBuilder*(ct: CoverTraffic, builder: BuildLoopProc) {.raises: [].} =
  ct.buildLoop = builder

proc setProofGenerator*(
    ct: CoverTraffic, generator: GenerateAndAppendProofProc
) {.raises: [].} =
  ct.generateAndAppendProof = generator

proc setPacketSender*(ct: CoverTraffic, sender: SendPacketProc) {.raises: [].} =
  ct.sendPacket = sender

const
  DefaultRateLimit = 100 ## Default `R_node` and `R_base` per epoch (§7).
  DefaultEpochDuration* = 10.seconds ## Default epoch duration `P` (§7).
  DefaultSilentEpochTolerance* = 0.01
    ## Default `ε_silent`, the bound on
    ## `Pr[Poisson(P / μ_tick) > floor(R_base / L)]` (§7).
  BuildYield = ZeroDuration
    ## How long a build keeps the build gate after it ends: one turn of the
    ## event loop, so a tick's proof runs between successive builds (§9.1).

type CoverConf* = object
  ## Cover traffic that `MixProtocol` builds, and runs while the membership of
  ## its spam protection is `Ready` with a rate limit of at least `baseSlots`.
  ## `R_node` is that rate limit and `P` the spam protection's epoch duration.
  baseSlots*: int = DefaultRateLimit
    ## `R_base`, the same on every node; sets the origination share.
  tickMean*: Duration = ZeroDuration
    ## `μ_tick`, the same on every node (ZeroDuration = derived).
  silentEpochTolerance*: float64 = DefaultSilentEpochTolerance
    ## `ε_silent`, in (0, 0.26), the same on every node.
  queueLimit*: int = 0
    ## Originations that may wait for a tick (0 = the mean tick count of one
    ## epoch).

static:
  doAssert DefaultRateLimit >= PathLength,
    "DefaultRateLimit (" & $DefaultRateLimit & ") must be >= PathLength (" & $PathLength &
      ")"

proc gate(ct: CoverTraffic): AsyncSemaphore {.raises: [].} =
  ## The build gate, created on first use so every strategy has one.
  if ct.buildGate.isNil:
    ct.buildGate = newAsyncSemaphore(1)
  ct.buildGate

proc tryEnterBuildGate(ct: CoverTraffic): bool {.raises: [].} =
  ct.gate().tryAcquire()

proc enterBuildGate(
    ct: CoverTraffic
): Future[void] {.async: (raises: [CancelledError], raw: true).} =
  ct.gate().acquire()

proc leaveBuildGate(ct: CoverTraffic) {.raises: [].} =
  try:
    ct.gate().release()
  except AsyncSemaphoreError as e:
    raiseAssert "build gate left without entering it: " & e.msg

template withBuildGate*(cover: Opt[CoverTraffic], build: untyped) =
  ## Runs `build` once no other build holds the build gate of `cover`, and keeps
  ## the gate for `BuildYield` after it. Without cover traffic it runs directly.
  let gated = cover.get(nil)
  if not gated.isNil:
    # `acquire` allocates a future even when the gate is free. A release hands
    # the gate to the oldest waiter, so builds keep the order they arrived in.
    if not gated.tryEnterBuildGate():
      await gated.enterBuildGate()
  try:
    build
    if not gated.isNil:
      await sleepAsync(BuildYield)
  finally:
    if not gated.isNil:
      gated.leaveBuildGate()

template withBuildGate*(ct: CoverTraffic, build: untyped) =
  withBuildGate(Opt.some(CoverTraffic(ct)), build)

func poissonTailAbove(mean: float64, s: int): float64 {.raises: [].} =
  ## `Pr[Poisson(mean) > s]` for `mean > 0`.
  # Each term is computed in log space, because `exp(-mean)` underflows to
  # zero for a mean above about 745.
  let logMean = ln(mean)
  var cdf = 0.0
  for k in 0 .. s:
    cdf += exp(float64(k) * logMean - mean - lgamma(float64(k + 1)))
  max(0.0, 1.0 - cdf)

func checkSilentEpochTolerance(silentEpochTolerance: float64) {.raises: [].} =
  # `Pr[Poisson(s) > s]` is at least 0.264, at `s = 1`, so below 0.26 a mean
  # equal to the share is always rejected.
  doAssert silentEpochTolerance > 0.0 and silentEpochTolerance < 0.26,
    "silentEpochTolerance (" & $silentEpochTolerance & ") must be in (0, 0.26)"

func maxMeanTicksPerEpoch(
    originationShare: int, silentEpochTolerance: float64
): int {.raises: [].} =
  ## Largest whole mean tick count per epoch whose Poisson count exceeds
  ## `originationShare` with probability at most `silentEpochTolerance` (§3, §7).
  doAssert originationShare > 0,
    "originationShare (" & $originationShare & ") must be > 0"
  checkSilentEpochTolerance(silentEpochTolerance)
  # The tail grows with the mean, so bisect between an admitted mean `low` and
  # a rejected mean `high`, the share (`checkSilentEpochTolerance`).
  var low = 0
  var high = originationShare
  while high - low > 1:
    let mid = (low + high) div 2
    if poissonTailAbove(float64(mid), originationShare) <= silentEpochTolerance:
      low = mid
    else:
      high = mid
  low

func supplyTargetFor(
    meanTicksPerEpoch: float64, originationShare: int, silentEpochTolerance: float64
): int {.raises: [].} =
  ## The loop supply target, from 1 to `originationShare`: the smallest count that
  ## an epoch's ticks exceed with probability at most `silentEpochTolerance` (§9.1).
  # One pass over the Poisson terms, each from the one before. The terms are
  # kept in log space, as in `poissonTailAbove`.
  let logMean = ln(meanTicksPerEpoch)
  var logTerm = -meanTicksPerEpoch
  var cdf = exp(logTerm)
  for count in 1 ..< originationShare:
    logTerm += logMean - ln(float64(count))
    cdf += exp(logTerm)
    if 1.0 - cdf <= silentEpochTolerance:
      return count
  originationShare

proc warnIfShareExceeded(
    meanTicksPerEpoch: float64,
    share: int,
    tickMean: Duration,
    silentEpochTolerance: float64,
) {.raises: [].} =
  # A separate proc, because the constructor takes a typedesc: it is generic
  # and would expand this log statement in the caller's module.
  if poissonTailAbove(meanTicksPerEpoch, share) > silentEpochTolerance:
    warn "Tick mean exceeds the origination share in more epochs than the silent-epoch tolerance",
      tickMean, originationShare = share, tolerance = silentEpochTolerance

type
  Origination = ref object ## An entry of the origination queue (§5.2).
    ready: ReadyPacket
    rebuild: Opt[RebuildProc]
    sent: OriginationFuture
    queued: bool ## False once a tick takes it, or it leaves the queue otherwise

  PoissonRateCoverTraffic* = ref object of CoverTraffic
    ## Emits one packet on every tick of a Poisson origination clock (§5.1).
    rng: Rng
    tickMean: Duration
    queueLimit: int
    loopBuildRetryBackoff: Duration
      ## Wait before retrying a failed loop build: `μ_tick`, since no tick needs a
      ## loop sooner on average. A field, so tests can shorten it.
    supplyTarget: int
      ## Loops held built ahead of the ticks (§9.1). At 0, a tick with nothing
      ## waiting builds its loop on demand, which delays it (§8.1).
    epochDuration: Duration
    queue: Deque[Origination]
    loopSupply: Deque[ReadyPacket]
    pendingTicks: int
    writes: Table[uint, FutureBase] ## Tick writes in flight, by future id
    tickEvent: AsyncEvent
    supplyEvent: AsyncEvent
    rebuildEvent: AsyncEvent
    clockLoop: Future[void]
    tickLoop: Future[void]
    supplyLoop: Future[void]
    rebuildLoop: Future[void]
    epochTimerLoop: Future[void]
    useInternalEpochTimer: bool
    running: bool
    stopping: Future[void].Raising([CancelledError])
      ## Completes when a `stop` in progress has ended every loop and every
      ## tick write in flight, and cleared the queues
    silentTicks: int

proc new*(
    T: typedesc[PoissonRateCoverTraffic],
    totalSlots: int = DefaultRateLimit,
    baseSlots: int = DefaultRateLimit,
    epochDuration: Duration = DefaultEpochDuration,
    tickMean: Duration = ZeroDuration,
    queueLimit: int = 0,
    silentEpochTolerance: float64 = DefaultSilentEpochTolerance,
    rng: Rng,
): T {.raises: [].} =
  ## `totalSlots` is `R_node` and `epochDuration` is `P`. See `CoverConf` for
  ## `baseSlots`, `tickMean`, `silentEpochTolerance` and `queueLimit`.
  doAssert totalSlots > 0, "totalSlots (" & $totalSlots & ") must be > 0"
  doAssert baseSlots > 0 and baseSlots <= totalSlots,
    "baseSlots (" & $baseSlots & ") must be in [1, totalSlots] ([1, " & $totalSlots &
      "])"
  doAssert epochDuration > ZeroDuration,
    "epochDuration (" & $epochDuration & ") must be > 0"
  doAssert tickMean >= ZeroDuration, "tickMean (" & $tickMean & ") must be >= 0"
  doAssert queueLimit >= 0, "queueLimit (" & $queueLimit & ") must be >= 0"
  checkSilentEpochTolerance(silentEpochTolerance)
  doAssert not rng.isNil, "rng must not be nil"

  let share = originationShareFor(baseSlots)
  # A derived mean comes from a whole tick count, which the truncated
  # division of the epoch by it would not give back exactly.
  let (mean, meanTicksPerEpoch) =
    if tickMean > ZeroDuration:
      (tickMean, float64(epochDuration.nanoseconds) / float64(tickMean.nanoseconds))
    else:
      # The tick mean of §7.
      let ticks = maxMeanTicksPerEpoch(share, silentEpochTolerance)
      doAssert ticks > 0,
        "origination share (" & $share &
          ") admits no tick rate within the silent-epoch tolerance; raise baseSlots"
      (epochDuration div ticks, float64(ticks))

  warnIfShareExceeded(meanTicksPerEpoch, share, mean, silentEpochTolerance)

  let supplyTarget = supplyTargetFor(meanTicksPerEpoch, share, silentEpochTolerance)

  T(
    slotPool: SlotPool.new(totalSlots, share),
    rng: rng,
    tickMean: mean,
    queueLimit:
      if queueLimit > 0:
        queueLimit
      else:
        max(1, int(ceil(meanTicksPerEpoch))),
    loopBuildRetryBackoff: mean,
    supplyTarget: supplyTarget,
    epochDuration: epochDuration,
    queue: initDeque[Origination](),
    loopSupply: initDeque[ReadyPacket](),
    tickEvent: newAsyncEvent(),
    supplyEvent: newAsyncEvent(),
    rebuildEvent: newAsyncEvent(),
    useInternalEpochTimer: true,
  )

proc sampleGap(ct: PoissonRateCoverTraffic): Duration {.raises: [].} =
  ## Exponential gap with mean `μ_tick`, independent of every previous gap and
  ## of whether anything is waiting (§5.1 step 1).
  const Float64MantissaBits = 53
  let rand53 = ct.rng.generate(uint64) shr (64 - Float64MantissaBits)
  let u = (float64(rand53) + 0.5) / float64(1'u64 shl Float64MantissaBits)
  nanoseconds(int64(-ln(u) * float64(ct.tickMean.nanoseconds)))

func proofAllowance(ct: PoissonRateCoverTraffic): Duration {.raises: [].} =
  ## How long before its records grow too old a packet is too old for a tick:
  ## `P / R_node`, the mean proving time that §5.1 allows.
  # A slower proof and the first-hop dial fall within the grace window `G` (Mix
  # Key Rotation spec §2).
  ct.epochDuration div ct.slotPool.totalSlots

func takeBy(
    ct: PoissonRateCoverTraffic, ready: ReadyPacket
): Opt[Moment] {.raises: [].} =
  ## The last moment a tick may take `ready` and still send it before its records
  ## grow too old, or none when they never do (§5.1 step 3).
  let staleAt = ready.recordsStaleAt.valueOr:
    return Opt.none(Moment)
  Opt.some(staleAt - ct.proofAllowance)

func tooOldForTick(
    ct: PoissonRateCoverTraffic, ready: ReadyPacket, now: Moment
): bool {.raises: [].} =
  let takeBy = ct.takeBy(ready).valueOr:
    return false
  now >= takeBy

proc waitUntil(
    event: AsyncEvent, deadline: Opt[Moment]
) {.async: (raises: [CancelledError]).} =
  let at = deadline.valueOr:
    await event.wait()
    return
  let now = Moment.now()
  if at > now:
    discard await event.wait().withTimeout(at - now)

proc prove(
    ct: PoissonRateCoverTraffic, ready: ReadyPacket, claim: SlotClaim
): Future[Opt[seq[byte]]] {.async: (raises: [CancelledError]).} =
  ## The tick's packet with its proof appended, or none when the proof fails: the
  ## tick is then silent and its slot stays claimed (§4.2, §5.1 step 4).
  let proved = (await ct.generateAndAppendProof(ready.packet, claim.epoch)).valueOr:
    debug "Failed to prove tick packet", err = error
    ct.silentTicks += 1
    return Opt.none(seq[byte])
  Opt.some(proved)

proc complete(item: Origination, res: Result[void, string]) {.raises: [].} =
  ## Completes the origination's send, unless its sender has given up on it.
  if not item.sent.finished:
    item.sent.complete(res)

proc writeOrigination(
    ct: PoissonRateCoverTraffic, item: Origination, proved: seq[byte]
) {.async: (raises: [CancelledError]).} =
  let outcome =
    try:
      await ct.sendPacket(item.ready, proved)
    except CancelledError as e:
      item.complete(Result[void, string].err("Cover traffic stopped"))
      raise e
  case outcome
  of NotSent:
    item.complete(Result[void, string].err("Failed to send to the first hop"))
  of Sent:
    item.complete(Result[void, string].ok())

proc track(ct: PoissonRateCoverTraffic, write: FutureBase) {.raises: [].} =
  ## Keeps a tick's write until it finishes, so `stop` can end it.
  # Not limited, because a limit would make a tick wait for an earlier tick's
  # dial (§5.1).
  if write.finished:
    return
  let id = write.id
  ct.writes[id] = write
  write.addCallback(
    proc(_: pointer) {.gcsafe, raises: [].} =
      ct.writes.del(id)
  )

proc removeAt(queue: var Deque[Origination], index: int): Origination {.raises: [].} =
  ## Removes the origination at `index`, keeping the others in order.
  let item = queue[index]
  if index == 0:
    discard queue.popFirst()
  else:
    for i in index ..< queue.len - 1:
      queue[i] = queue[i + 1]
    discard queue.popLast()
  item.queued = false
  item

proc takeOrigination(
    ct: PoissonRateCoverTraffic, now: Moment
): Opt[Origination] {.raises: [].} =
  ## The first queued origination whose records are current (§5.1 step 3). One
  ## whose records are too old keeps its place and is rebuilt (§5.2).
  var index = -1
  for i in 0 ..< ct.queue.len:
    if not ct.tooOldForTick(ct.queue[i].ready, now):
      index = i
      break
  if ct.queue.len > 0 and index != 0:
    ct.rebuildEvent.fire()
  if index < 0:
    return Opt.none(Origination)
  Opt.some(ct.queue.removeAt(index))

func rejectTooOld(
    ct: PoissonRateCoverTraffic, built: Result[ReadyPacket, string], now: Moment
): Result[ReadyPacket, string] {.raises: [].} =
  ## `built`, or an error when even its fresh records are too old for a tick.
  let ready = ?built
  if ct.tooOldForTick(ready, now):
    return err("Records too old for a tick")
  ok(ready)

proc takeLoop(
    ct: PoissonRateCoverTraffic, now: Moment
): Future[Result[ReadyPacket, string]] {.async: (raises: [CancelledError]).} =
  ## A held loop packet whose records are current, else one built on demand
  ## (§5.1 step 3.b).
  while ct.loopSupply.len > 0:
    let held = ct.loopSupply.popFirst()
    if not ct.tooOldForTick(held, now):
      return ok(held)
  ct.rejectTooOld(await ct.buildLoop(), Moment.now())

proc serveLoop(
    ct: PoissonRateCoverTraffic, claim: SlotClaim, now: Moment
) {.async: (raises: [CancelledError]).} =
  ## Carries a loop packet on the tick.
  # Refills the supply only once the write has started or the tick is silent, so
  # no build delays a loop tick: a real tick would not wait for one.
  defer:
    ct.supplyEvent.fire()
  let built =
    try:
      await ct.takeLoop(now)
    except CancelledError as e:
      # No proof has used the slot yet.
      ct.slotPool.returnSlot(claim)
      raise e
  # A failed build keeps its slot, so the free slots do not reveal it.
  let ready = built.valueOr:
    return
  let proved = (await ct.prove(ready, claim)).valueOr:
    return
  if not ct.running:
    return
  ct.track(ct.sendPacket(ready, proved))

proc serveOrigination(
    ct: PoissonRateCoverTraffic, item: Origination, claim: SlotClaim
) {.async: (raises: [CancelledError]).} =
  ## Carries a waiting real origination on the tick.
  let proved =
    try:
      await ct.prove(item.ready, claim)
    except CancelledError as e:
      item.complete(Result[void, string].err("Cover traffic stopped"))
      raise e
  let packet = proved.valueOr:
    item.complete(
      Result[void, string].err("Failed to generate the DoS protection proof")
    )
    return
  if not ct.running:
    item.complete(Result[void, string].err("Cover traffic stopped"))
    return
  ct.track(ct.writeOrigination(item, packet))

proc serveTick(ct: PoissonRateCoverTraffic) {.async: (raises: [CancelledError]).} =
  ## Carries a waiting real origination on the tick, else a loop packet (§5.1
  ## steps 2 to 5).
  let claim = ct.slotPool.claimSlot(Tick).valueOr:
    ct.silentTicks += 1
    return
  let now = Moment.now()
  let item = ct.takeOrigination(now).valueOr:
    await ct.serveLoop(claim, now)
    return
  await ct.serveOrigination(item, claim)

proc runClock(ct: PoissonRateCoverTraffic) {.async: (raises: [CancelledError]).} =
  ## The origination clock. Ticks are scheduled on absolute times, so the
  ## process stays Poisson however long each tick takes to serve.
  var next = Moment.now()
  while ct.running:
    next = next + ct.sampleGap()
    let now = Moment.now()
    if next > now:
      await sleepAsync(next - now)
    ct.pendingTicks += 1
    ct.tickEvent.fire()

proc runTicks(ct: PoissonRateCoverTraffic) {.async: (raises: [CancelledError]).} =
  ## Proves ticks one at a time, in the order they fire. None is dropped or
  ## merged (§5.1).
  while ct.running:
    if ct.pendingTicks == 0:
      ct.tickEvent.clear()
      await ct.tickEvent.wait()
      continue
    ct.pendingTicks -= 1
    await ct.serveTick()

proc removeSent(queue: var Deque[Origination], sent: OriginationFuture) {.raises: [].} =
  ## Removes the origination that `sent` belongs to.
  for i in 0 ..< queue.len:
    if queue[i].sent == sent:
      discard queue.removeAt(i)
      return

proc fail(
    ct: PoissonRateCoverTraffic, item: Origination, reason: string
) {.raises: [].} =
  ct.queue.removeSent(item.sent)
  item.complete(Result[void, string].err(reason))

proc runRebuilds(ct: PoissonRateCoverTraffic) {.async: (raises: [CancelledError]).} =
  ## Rebuilds each queued origination once its records are too old for a tick.
  ## One that cannot be rebuilt fails (§5.1 step 3, §5.2).
  while ct.running:
    ct.rebuildEvent.clear()
    let now = Moment.now()
    # Collected first, because the queue may change while a rebuild waits for
    # the build gate.
    var tooOld: seq[Origination]
    var nextTakeBy = Opt.none(Moment)
    for item in ct.queue:
      if ct.tooOldForTick(item.ready, now):
        tooOld.add(item)
      else:
        nextTakeBy = earliest(nextTakeBy, ct.takeBy(item.ready))

    for item in tooOld:
      let rebuild = item.rebuild.valueOr:
        if item.queued:
          ct.fail(item, "Records grew too old while queued")
        continue
      ct.withBuildGate:
        # A tick or a withdrawal may have taken it while the gate was held.
        block rebuildItem:
          if not item.queued:
            break rebuildItem
          let ready = ct.rejectTooOld(rebuild(), Moment.now()).valueOr:
            ct.fail(item, "Failed to rebuild: " & error)
            break rebuildItem
          item.ready = ready
          nextTakeBy = earliest(nextTakeBy, ct.takeBy(ready))

    await ct.rebuildEvent.waitUntil(nextTakeBy)

proc runSupply(ct: PoissonRateCoverTraffic) {.async: (raises: [CancelledError]).} =
  ## Keeps the loop supply at its target (§9.1), and discards held packets too
  ## old for a tick (§5.1 step 3, Mix Key Rotation spec §5).
  # The earliest moment a held packet may become too old. Ticks take packets
  # from the supply, so it can be earlier than any held packet's.
  var nextTakeBy = Opt.none(Moment)
  while ct.running:
    ct.supplyEvent.clear()
    let now = Moment.now()
    if nextTakeBy.get(Moment.high()) <= now:
      nextTakeBy = Opt.none(Moment)
      for _ in 0 ..< ct.loopSupply.len:
        let held = ct.loopSupply.popFirst()
        if not ct.tooOldForTick(held, now):
          nextTakeBy = earliest(nextTakeBy, ct.takeBy(held))
          ct.loopSupply.addLast(held)

    while ct.loopSupply.len < ct.supplyTarget:
      var built: Result[ReadyPacket, string]
      ct.withBuildGate:
        built = ct.rejectTooOld(await ct.buildLoop(), Moment.now())
      let ready = built.valueOr:
        await sleepAsync(ct.loopBuildRetryBackoff)
        continue
      nextTakeBy = earliest(nextTakeBy, ct.takeBy(ready))
      ct.loopSupply.addLast(ready)

    await ct.supplyEvent.waitUntil(nextTakeBy)

proc runEpochTimer(ct: PoissonRateCoverTraffic) {.async: (raises: [CancelledError]).} =
  ## Advances the epochs every `P`. Numbering goes on from the current epoch,
  ## so a restart never announces that epoch again.
  var epochCounter = ct.slotPool.epoch
  heartbeat "Cover traffic epoch timer", ct.epochDuration, sleepFirst = true:
    epochCounter += 1
    ct.onEpochChange(epochCounter)

method useExternalEpochs*(ct: PoissonRateCoverTraffic) {.gcsafe, raises: [].} =
  ct.useInternalEpochTimer = false

method checkAccepting*(
    ct: PoissonRateCoverTraffic
): Result[void, string] {.gcsafe, raises: [].} =
  if not ct.running:
    return err("Origination clock is not running")
  if ct.queue.len >= ct.queueLimit:
    return err("Origination queue is full")
  ok()

method submit*(
    ct: PoissonRateCoverTraffic,
    ready: ReadyPacket,
    rebuild: Opt[RebuildProc] = Opt.none(RebuildProc),
): Result[OriginationFuture, string] {.gcsafe, raises: [].} =
  ?ct.checkAccepting()

  let sent = OriginationFuture.init("PoissonRateCoverTraffic.submit")
  let item = Origination(ready: ready, rebuild: rebuild, sent: sent, queued: true)
  ct.queue.addLast(item)
  if ready.recordsStaleAt.isSome:
    # The rebuild loop sleeps until the earliest moment a queued origination
    # becomes too old for a tick.
    ct.rebuildEvent.fire()
  ok(sent)

method withdraw*(
    ct: PoissonRateCoverTraffic, sent: OriginationFuture
) {.gcsafe, raises: [].} =
  ct.queue.removeSent(sent)

method start*(ct: PoissonRateCoverTraffic) {.async: (raises: [CancelledError]).} =
  # A cancelled loop runs until its next await, so wait for the previous run to
  # end. `join` keeps a cancelled `start` from cancelling that stop.
  while not ct.stopping.isNil:
    await ct.stopping.join()
  if ct.running:
    return

  doAssert ct.buildLoop != nil, "buildLoop callback must be set before start"
  doAssert ct.sendPacket != nil, "sendPacket callback must be set before start"
  doAssert ct.generateAndAppendProof != nil,
    "generateAndAppendProof callback must be set before start"

  ct.running = true
  ct.tickLoop = ct.runTicks()
  ct.clockLoop = ct.runClock()
  ct.rebuildLoop = ct.runRebuilds()
  ct.supplyLoop = ct.runSupply()

  if ct.useInternalEpochTimer:
    ct.epochTimerLoop = ct.runEpochTimer()

  debug "Cover traffic started",
    tickMean = ct.tickMean,
    originationShare = ct.slotPool.originationShare,
    queueLimit = ct.queueLimit,
    internalEpochTimer = ct.useInternalEpochTimer

proc failQueued(queue: var Deque[Origination], reason: string) {.raises: [].} =
  while queue.len > 0:
    let item = queue.popFirst()
    item.queued = false
    item.complete(Result[void, string].err(reason))

method stop*(ct: PoissonRateCoverTraffic) {.async: (raises: []).} =
  ## Returns once every loop and every tick write in flight has ended.
  # A `start` that waited for the same `stop` may have begun a new run, which
  # this call then stops.
  while not ct.stopping.isNil:
    await noCancel ct.stopping.join()
  if not ct.running:
    return
  ct.running = false
  # Failed before the waits below, which last as long as a proof that ignores
  # cancellation.
  ct.queue.failQueued("Cover traffic stopped")
  let stopping =
    Future[void].Raising([CancelledError]).init("PoissonRateCoverTraffic.stop")
  ct.stopping = stopping
  var cancelled: seq[FutureBase]
  for loop in [
    ct.clockLoop, ct.tickLoop, ct.supplyLoop, ct.rebuildLoop, ct.epochTimerLoop
  ]:
    if not loop.isNil:
      cancelled.add(loop.cancelAndWait())
  await noCancel allFutures(cancelled)
  # The tick loop has ended, so no tick starts another write. A write leaves the
  # table on a later turn, so the table does not change during this loop.
  var ended: seq[FutureBase]
  for write in ct.writes.values:
    ended.add(write.cancelAndWait())
  await noCancel allFutures(ended)
  # Cleared once the loops have ended, because a cancelled loop still runs
  # until its next await and may add a loop packet to the supply.
  ct.clockLoop = nil
  ct.tickLoop = nil
  ct.supplyLoop = nil
  ct.rebuildLoop = nil
  ct.epochTimerLoop = nil
  ct.pendingTicks = 0
  ct.loopSupply.clear()
  ct.stopping = nil
  stopping.complete()
  trace "Cover traffic stopped"

func silentTicks*(ct: PoissonRateCoverTraffic): int {.raises: [].} =
  ## Ticks silent because the origination share was used up or a proof failed,
  ## not because a loop build failed. May be exported (§9.2).
  ct.silentTicks
