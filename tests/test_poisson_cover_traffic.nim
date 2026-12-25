# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, sequtils, tables]
from std/os import sleep
import chronos
import results
import libp2p_mix/poisson_cover_traffic {.all.}
import libp2p_mix/[serialization, sphinx]
import libp2p/[multiaddress, peerid]
import libp2p/crypto/[crypto, secp]
import ./tools/[unittest, crypto]
import ./utils

privateAccess(PoissonRateCoverTraffic)
privateAccess(SlotPool)
privateAccess(SlotClaim)

proc makePeerInfo(): (PeerId, MultiAddress) =
  let kp = SkKeyPair.random(rng())
  let pubKeyProto = PublicKey(scheme: Secp256k1, skkey: kp.pubkey)
  let pid = PeerId.init(pubKeyProto).expect("PeerId init")
  let ma = MultiAddress.init("/ip4/127.0.0.1/tcp/5000").expect("valid multiaddress")
  (pid, ma)

proc makeReady(
    payload: seq[byte], recordsStaleAt: Opt[Moment] = Opt.none(Moment)
): ReadyPacket =
  let (pid, ma) = makePeerInfo()
  ReadyPacket(
    packet: payload,
    firstHopPeerId: pid,
    firstHopAddr: ma,
    recordsStaleAt: recordsStaleAt,
  )

proc mockBuildLoop(
    builds: ref int = nil,
    recordsStaleAt: Opt[Moment] = Opt.none(Moment),
    payload: seq[byte] = newSeq[byte](PacketSize),
): BuildLoopProc =
  let ready = makeReady(payload, recordsStaleAt)
  return proc(): Future[Result[ReadyPacket, string]] {.
      async: (raises: [CancelledError])
  .} =
    if not builds.isNil:
      inc builds[]
    return ok(ready)

proc mockBuildLoopFailing(): BuildLoopProc =
  return proc(): Future[Result[ReadyPacket, string]] {.
      async: (raises: [CancelledError])
  .} =
    return err("mock build failure")

proc mockRebuild(ready: ReadyPacket, rebuilds: ref int = nil): RebuildProc =
  ## Builds `ready`, and counts its calls in `rebuilds` if set.
  return proc(): Result[ReadyPacket, string] {.raises: [].} =
    if not rebuilds.isNil:
      inc rebuilds[]
    ok(ready)

proc mockRebuildFailing(): RebuildProc =
  return proc(): Result[ReadyPacket, string] {.raises: [].} =
    err("mock build failure")

proc countingProver(
    proofs: ref int, failures: ref int = nil
): GenerateAndAppendProofProc =
  ## Counts the proofs it makes. While `failures` is above zero, each call fails
  ## and decrements it.
  return proc(
      packet: seq[byte], epoch: uint64
  ): Future[Result[seq[byte], string]] {.async: (raises: [CancelledError]).} =
    if failures.isNil or failures[] == 0:
      proofs[] += 1
      return ok(packet)
    failures[] = failures[] - 1
    return err("mock proof failure")

func atLeast(count: ref int, n: int): bool =
  ## Whether `count` has reached `n`.
  # Bound to a local first: `count[] >= n` crashes the Nim 2.2.4 and 2.2.6
  # compilers.
  let value = count[]
  value >= n

proc gatedProver(
    gate: AsyncEvent, proofs: ref int, cancelled: ref bool = nil
): GenerateAndAppendProofProc =
  ## Proves each packet once `gate` fires, and counts the proofs. Sets
  ## `cancelled`, if given, when a proof is cancelled while it waits.
  return proc(
      packet: seq[byte], epoch: uint64
  ): Future[Result[seq[byte], string]] {.async: (raises: [CancelledError]).} =
    try:
      await gate.wait()
    except CancelledError as e:
      if not cancelled.isNil:
        cancelled[] = true
      raise e
    proofs[] += 1
    return ok(packet)

proc newFastClock(): PoissonRateCoverTraffic =
  ## A clock with a 5 ms tick mean, in epoch 1, which never advances. The 50 ms
  ## epoch keeps the tick mean within the share, so nothing warns.
  let ct = PoissonRateCoverTraffic.new(
    rng = rng(),
    totalSlots = 1000,
    baseSlots = 1000,
    epochDuration = 50.milliseconds,
    tickMean = 5.milliseconds,
  )
  ct.supplyTarget = 0
  ct.useExternalEpochs()
  ct.setProofGenerator(passThroughProver())
  ct.onEpochChange(1)
  ct

proc gatedBuildLoop(
    gate: AsyncEvent, calls: ref int, ready: ReadyPacket
): BuildLoopProc =
  ## Builds `ready` once `gate` fires.
  return proc(): Future[Result[ReadyPacket, string]] {.
      async: (raises: [CancelledError])
  .} =
    inc calls[]
    await gate.wait()
    return ok(ready)

proc gatedSendPacket(gate: AsyncEvent, calls: ref int = nil): SendPacketProc =
  ## Reports the packet sent once `gate` fires, and counts its calls in `calls`
  ## if set.
  return proc(
      ready: ReadyPacket, proved: seq[byte]
  ): Future[SendOutcome] {.async: (raises: [CancelledError]).} =
    if not calls.isNil:
      inc calls[]
    await gate.wait()
    return Sent

suite "SlotPool":
  test "origination share is floor(R_base / L)":
    check:
      originationShareFor(100) == 33
      originationShareFor(101) == 33
      originationShareFor(102) == 34
      originationShareFor(PathLength) == 1

  test "ticks and forwards count against their own shares":
    let pool = SlotPool.new(totalSlots = 6, originationShare = 2)
    pool.resetEpoch(1)
    check:
      pool.claimSlot(Tick) == Opt.some(SlotClaim(kind: Tick, epoch: 1))
      pool.claimSlot(Forward) == Opt.some(SlotClaim(kind: Forward, epoch: 1))
      pool.claimSlot(Tick).isSome
      pool.claimSlot(Tick).isNone
      pool.claimSlot(Forward).isSome
      pool.claimSlot(Forward).isSome
      pool.claimSlot(Forward).isSome
      pool.claimSlot(Forward).isNone
      pool.availableSlots(Tick) == 0
      pool.availableSlots(Forward) == 0

  test "an exhausted share does not borrow from the other":
    let pool = SlotPool.new(totalSlots = 4, originationShare = 1)
    pool.resetEpoch(1)
    for _ in 0 ..< 3:
      check pool.claimSlot(Forward).isSome
    check:
      pool.claimSlot(Forward).isNone
      pool.availableSlots(Tick) == 1
      pool.claimSlot(Tick).isSome

  test "a returned slot is free for a claim of the same kind":
    let pool = SlotPool.new(totalSlots = 2, originationShare = 1)
    pool.resetEpoch(1)
    let tick = pool.claimSlot(Tick).expect("tick slot")
    let forward = pool.claimSlot(Forward).expect("forward slot")
    pool.returnSlot(tick)
    pool.returnSlot(forward)
    check:
      pool.claimSlot(Tick).isSome
      pool.claimSlot(Forward).isSome

  test "a slot from an earlier epoch is not returned":
    let pool = SlotPool.new(totalSlots = 2, originationShare = 1)
    pool.resetEpoch(1)
    let tick = pool.claimSlot(Tick).expect("tick slot")
    pool.resetEpoch(2)
    discard pool.claimSlot(Tick)
    pool.returnSlot(tick)
    check pool.claimSlot(Tick).isNone

  test "an earlier epoch keeps the current epoch and its counts":
    let pool = SlotPool.new(totalSlots = 3, originationShare = 1)
    pool.resetEpoch(2)
    discard pool.claimSlot(Tick)
    discard pool.claimSlot(Forward)
    pool.resetEpoch(1)
    check:
      pool.epoch == 2
      pool.availableSlots(Tick) == 0
      pool.availableSlots(Forward) == 1

  test "a new slot total changes the forwarding share at the next epoch":
    let pool = SlotPool.new(totalSlots = 3, originationShare = 1)
    pool.resetEpoch(1)
    pool.setNextTotalSlots(6)
    pool.resetEpoch(1)
    check:
      pool.totalSlots == 3
      pool.availableSlots(Forward) == 2
    pool.resetEpoch(2)
    check:
      pool.totalSlots == 6
      pool.availableSlots(Forward) == 5
      pool.availableSlots(Tick) == 1

  test "a repeated announcement of the current epoch keeps the counts":
    let pool = SlotPool.new(totalSlots = 2, originationShare = 1)
    pool.resetEpoch(1)
    discard pool.claimSlot(Tick)
    pool.resetEpoch(1)
    check:
      pool.availableSlots(Tick) == 0
      pool.claimSlot(Tick).isNone

  test "epoch change resets both counts":
    let pool = SlotPool.new(totalSlots = 3, originationShare = 1)
    pool.resetEpoch(1)
    discard pool.claimSlot(Tick)
    discard pool.claimSlot(Forward)
    pool.resetEpoch(2)
    check:
      pool.epoch == 2
      pool.availableSlots(Tick) == 1
      pool.availableSlots(Forward) == 2
      pool.claimSlot(Tick) == Opt.some(SlotClaim(kind: Tick, epoch: 2))

  test "invalid configurations are rejected":
    expect AssertionDefect:
      discard SlotPool.new(totalSlots = 0, originationShare = 0)
    expect AssertionDefect:
      discard SlotPool.new(totalSlots = 2, originationShare = 3)
    expect AssertionDefect:
      discard originationShareFor(PathLength - 1)

suite "Tick mean derivation":
  test "spec example: share 33 over 10 s admits 21 ticks per epoch":
    ## Mix Cover Traffic spec §7: R_base = 100, L = 3, P = 10 s, ε_silent = 0.01.
    check:
      maxMeanTicksPerEpoch(33, DefaultSilentEpochTolerance) == 21

  test "a share above the floating-point range of exp(-mean) is derived":
    ## `exp(-mean)` underflows for a mean above about 745. With share 1000 the
    ## Poisson tail bound puts the mean tick count about 2.33 standard
    ## deviations below 1000.
    check maxMeanTicksPerEpoch(1000, DefaultSilentEpochTolerance) == 928

  test "the derived tick count is the largest one the tolerance admits":
    ## Pr[Poisson(79) > 100] <= 0.01 < Pr[Poisson(80) > 100].
    check:
      maxMeanTicksPerEpoch(4, DefaultSilentEpochTolerance) == 1
      maxMeanTicksPerEpoch(100, DefaultSilentEpochTolerance) == 79

  test "a share too small for any tick rate is reported":
    check maxMeanTicksPerEpoch(3, DefaultSilentEpochTolerance) == 0
    # A share of floor(9 / 3) = 3 admits no tick.
    expect AssertionDefect:
      discard PoissonRateCoverTraffic.new(rng = rng(), totalSlots = 9, baseSlots = 9)

  test "default clock uses the derived tick mean, queue limit and supply target":
    ## 21 ticks per epoch (Mix Cover Traffic spec §7), and a supply of 32, the
    ## smallest count that 21 Poisson ticks exceed with probability at most
    ## 0.01: Pr[Poisson(21) > 32] = 0.009, Pr[Poisson(21) > 31] = 0.015.
    let ct = PoissonRateCoverTraffic.new(rng = rng())
    check:
      ct.slotPool.originationShare == 33
      ct.slotPool.forwardingShare == 67
      ct.tickMean == DefaultEpochDuration div 21
      ct.queueLimit == 21
      ct.supplyTarget == 32

  test "the supply target comes from the tick mean, not the origination share":
    ## Pr[Poisson(10) > 18] = 0.007, Pr[Poisson(10) > 17] = 0.014, so 10 ticks
    ## per epoch hold a supply of 18, well below the share of 33.
    let ct = PoissonRateCoverTraffic.new(rng = rng(), tickMean = 1.seconds)
    check ct.supplyTarget == 18

  test "the supply target lies between the mean tick count and the origination share":
    ## Mix Cover Traffic spec §9.1.
    for baseSlots in [12, 30, 100, 300, 1000]:
      let ct = PoissonRateCoverTraffic.new(
        rng = rng(), totalSlots = baseSlots, baseSlots = baseSlots
      )
      let share = originationShareFor(baseSlots)
      check:
        ct.supplyTarget >= maxMeanTicksPerEpoch(share, DefaultSilentEpochTolerance)
        ct.supplyTarget <= share

  test "sampled gaps are exponential with the tick mean":
    let ct = PoissonRateCoverTraffic.new(
      rng = rng(), epochDuration = 100.milliseconds, tickMean = 10.milliseconds
    )
    const Samples = 10_000
    var gaps: seq[Duration]
    var total = ZeroDuration
    for _ in 0 ..< Samples:
      let gap = ct.sampleGap()
      gaps.add(gap)
      total += gap
    let mean = float64(total.nanoseconds) / Samples
    let below = gaps.countIt(float64(it.nanoseconds) < mean)
    # Over 10,000 exponential gaps, the sample mean has a relative standard
    # error of 1%, and the share below the sample mean is 1 - 1/e = 0.632 with
    # a standard error of about 0.0031. Both bounds are about 5 standard
    # errors.
    check:
      abs(mean / float64(ct.tickMean.nanoseconds) - 1.0) < 0.05
      abs(below / Samples - 0.632) < 0.016

  test "a larger silent-epoch tolerance derives more ticks per epoch":
    check:
      maxMeanTicksPerEpoch(33, 0.1) >
        maxMeanTicksPerEpoch(33, DefaultSilentEpochTolerance)
      PoissonRateCoverTraffic.new(rng = rng(), silentEpochTolerance = 0.1).tickMean <
        PoissonRateCoverTraffic.new(rng = rng()).tickMean

  test "a nil rng is rejected":
    expect AssertionDefect:
      discard PoissonRateCoverTraffic.new(rng = nil)

  test "a silent-epoch tolerance outside (0, 0.26) is rejected":
    expect AssertionDefect:
      discard PoissonRateCoverTraffic.new(rng = rng(), silentEpochTolerance = 0.26)
    # With an explicit tick mean the tolerance only sets the warning, but it is
    # still range-checked.
    expect AssertionDefect:
      discard PoissonRateCoverTraffic.new(
        rng = rng(), tickMean = 1.seconds, silentEpochTolerance = 0.26
      )
    expect AssertionDefect:
      discard PoissonRateCoverTraffic.new(
        rng = rng(), tickMean = 1.seconds, silentEpochTolerance = 0.0
      )
    expect AssertionDefect:
      discard maxMeanTicksPerEpoch(33, 0.26)

  test "stake-weighted R_node keeps the R_base origination share and tick mean":
    ## The tick mean is the same on every node, whatever its R_node (Mix Cover
    ## Traffic spec §7, §8.6).
    let ct = PoissonRateCoverTraffic.new(rng = rng(), totalSlots = 400, baseSlots = 100)
    let base =
      PoissonRateCoverTraffic.new(rng = rng(), totalSlots = 100, baseSlots = 100)
    check:
      ct.slotPool.originationShare == 33
      ct.slotPool.forwardingShare == 367
      ct.tickMean == base.tickMean

  test "R_node below R_base is rejected":
    expect AssertionDefect:
      discard PoissonRateCoverTraffic.new(rng = rng(), totalSlots = 50, baseSlots = 100)

type RecordingClock = ref object of PoissonRateCoverTraffic
  announced: seq[uint64] ## Every epoch announced, including ignored ones

method onEpochChange(ct: RecordingClock, epoch: uint64) {.gcsafe, raises: [].} =
  ct.announced.add(epoch)
  procCall onEpochChange(CoverTraffic(ct), epoch)

suite "PoissonRateCoverTraffic":
  asyncTest "an idle tick emits a loop packet proved on an origination slot":
    let sent = new seq[seq[byte]]
    let proofs = new int
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(sent))
    ct.setProofGenerator(countingProver(proofs))
    await ct.start()
    defer:
      await ct.stop()

    await ct.serveTick()
    await ct.serveTick()
    check:
      sent[].len == 2
      proofs[] == 2
      ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare - 2

  asyncTest "a waiting origination takes the tick instead of a loop":
    let sent = new seq[seq[byte]]
    let builds = new int
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop(builds))
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    let fut = ct.submit(makeReady(@[7.byte])).expect("submitted")
    check:
      not fut.finished
      ct.queue.len == 1

    await ct.serveTick()
    check (await fut.wait(2.seconds)).isOk
    check:
      sent[] == @[@[7.byte]]
      builds[] == 0

  asyncTest "local messages are served in submission order":
    let sent = new seq[seq[byte]]
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    let first = ct.submit(makeReady(@[1.byte])).expect("submitted")
    let second = ct.submit(makeReady(@[2.byte])).expect("submitted")
    await ct.serveTick()
    check:
      first.finished
      not second.finished
    await ct.serveTick()
    check:
      second.finished
      sent[] == @[@[1.byte], @[2.byte]]

  asyncTest "submissions are rejected when the queue is full":
    let ct = newManualClock(queueLimit = 2, epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()
    defer:
      await ct.stop()

    check:
      ct.submit(makeReady(@[1.byte])).isOk
      ct.submit(makeReady(@[2.byte])).isOk
    let rejected = ct.submit(makeReady(@[3.byte]))
    check:
      rejected.isErr
      rejected.error == "Origination queue is full"

  test "submissions are rejected while the clock is not running":
    let ct = newManualClock()
    let rejected = ct.submit(makeReady(@[1.byte]))
    check:
      rejected.isErr
      rejected.error == "Origination clock is not running"

  asyncTest "a tick past the origination share is silent":
    let sent = new seq[seq[byte]]
    let ct = newManualClock(totalSlots = PathLength, epoch = 1) # share = 1
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    await ct.serveTick()
    check sent[].len == 1

    # The queued message waits for a tick with a slot, and nothing is emitted.
    let fut = ct.submit(makeReady(@[9.byte])).expect("submitted")
    await ct.serveTick()
    check:
      sent[].len == 1
      not fut.finished
      ct.silentTicks == 1

    ct.onEpochChange(2)
    await ct.serveTick()
    check (await fut.wait(2.seconds)).isOk
    check:
      sent[][^1] == @[9.byte]

  asyncTest "a failed loop build keeps its slot without counting a silent tick":
    let proofs = new int
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoopFailing())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    ct.setProofGenerator(countingProver(proofs))
    await ct.start()
    defer:
      await ct.stop()

    await ct.serveTick()
    check:
      proofs[] == 0
      ct.silentTicks == 0
      ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare - 1

  asyncTest "a loop whose proof fails leaves the tick silent and keeps its slot":
    let sent = new seq[seq[byte]]
    let proofs = new int
    let failures = new int
    failures[] = 1
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(sent))
    ct.setProofGenerator(countingProver(proofs, failures))
    await ct.start()
    defer:
      await ct.stop()

    await ct.serveTick()
    check:
      sent[].len == 0
      proofs[] == 0
      ct.silentTicks == 1
      ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare - 1

  asyncTest "the internal epoch timer goes on numbering after a restart":
    let ct = RecordingClock.new(
      rng = rng(), epochDuration = 50.milliseconds, tickMean = 1.hours
    )
    ct.supplyTarget = 0
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    ct.setProofGenerator(passThroughProver())
    await ct.start()
    checkUntilTimeout:
      ct.announced.len >= 2
    await ct.stop()
    let before = ct.announced.len
    await ct.start()
    defer:
      await ct.stop()

    checkUntilTimeout:
      ct.announced.len > before
    check ct.announced[before] == ct.announced[before - 1] + 1

  asyncTest "an origination whose proof fails fails and keeps its slot":
    let sent = new seq[seq[byte]]
    let proofs = new int
    let failures = new int
    failures[] = 1
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop(nil, Opt.none(Moment), @[0.byte]))
    ct.setPacketSender(mockSendPacket(sent))
    ct.setProofGenerator(countingProver(proofs, failures))
    await ct.start()
    defer:
      await ct.stop()

    let fut = ct.submit(makeReady(@[5.byte])).expect("submitted")
    await ct.serveTick()
    let res = await fut.wait(2.seconds)
    check:
      res.isErr
      res.error == "Failed to generate the DoS protection proof"
      ct.queue.len == 0
      ct.silentTicks == 1
      sent[].len == 0
      ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare - 1

    # The prover recovers, and the next tick carries a loop.
    await ct.serveTick()
    check:
      sent[] == @[@[0.byte]]
      proofs[] == 1

  asyncTest "a tick whose packet is not sent keeps its slot and fails its send":
    let proofs = new int
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]], NotSent))
    ct.setProofGenerator(countingProver(proofs))
    await ct.start()
    defer:
      await ct.stop()

    let fut = ct.submit(makeReady(@[1.byte])).expect("submitted")
    await ct.serveTick()
    let res = await fut.wait(2.seconds)
    check:
      res.isErr
      res.error == "Failed to send to the first hop"
    await ct.serveTick()
    check:
      proofs[] == 2
      ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare - 2

  asyncTest "a slow first hop does not delay the next tick's proof":
    let gate = newAsyncEvent()
    let sends = new int
    let proofs = new int
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(gatedSendPacket(gate, sends))
    ct.setProofGenerator(countingProver(proofs))
    await ct.start()
    defer:
      await ct.stop()

    let first = ct.submit(makeReady(@[1.byte])).expect("submitted")
    check await ct.serveTick().withTimeout(2.seconds)
    await ct.serveTick()
    check:
      proofs[] == 2
      sends[] == 2
      not first.finished
    gate.fire()
    check (await first.wait(2.seconds)).isOk
    checkUntilTimeout:
      ct.writes.len == 0

  asyncTest "ticks that fire during a slow proof are all proved in fire order":
    let gate = newAsyncEvent()
    let proofs = new int
    let sent = new seq[seq[byte]]
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop(nil, Opt.none(Moment), @[0.byte]))
    ct.setPacketSender(mockSendPacket(sent))
    ct.setProofGenerator(gatedProver(gate, proofs))
    await ct.start()
    defer:
      await ct.stop()

    var queued: seq[OriginationFuture]
    for payload in 1'u8 .. 3'u8:
      queued.add(ct.submit(makeReady(@[payload])).expect("submitted"))
    # Four ticks fire as the clock would fire them. The first one's proof waits
    # on the gate, and the other three wait behind it.
    ct.pendingTicks += 4
    ct.tickEvent.fire()
    checkUntilTimeout:
      ct.pendingTicks == 3
    gate.fire()
    checkUntilTimeout:
      proofs[] == 4
    for fut in queued:
      check (await fut.wait(2.seconds)).isOk
    check:
      sent[] == @[@[1.byte], @[2.byte], @[3.byte], @[0.byte]]
      ct.pendingTicks == 0

  asyncTest "ticks due while the event loop is blocked still fire":
    let proofs = new int
    let ct = newFastClock()
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    ct.setProofGenerator(countingProver(proofs))
    await ct.start()
    defer:
      await ct.stop()

    # Blocks the event loop for about 60 tick means.
    sleep(300)
    # A fixed wait of about 4 tick means, because a clock that dropped the
    # blocked ticks would also reach the count in time.
    await sleepAsync(20.milliseconds)
    check proofs.atLeast(20)

  asyncTest "stop clears the ticks still waiting":
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    # The gate never fires, so the first tick's proof never finishes.
    ct.setProofGenerator(gatedProver(newAsyncEvent(), new int))
    await ct.start()

    ct.pendingTicks += 3
    ct.tickEvent.fire()
    checkUntilTimeout:
      ct.pendingTicks == 2
    await ct.stop()
    check ct.pendingTicks == 0

  asyncTest "a tick carries a held loop whose records are still current":
    let sent = new seq[seq[byte]]
    let ct = newManualClock(withSupply = true, epoch = 1)
    # Far beyond the proof allowance, P / R_node = 100 ms.
    let staleAt = Opt.some(Moment.now() + 1.hours)
    ct.setLoopBuilder(mockBuildLoop(nil, staleAt, @[1.byte]))
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    checkUntilTimeout:
      ct.loopSupply.len == ct.supplyTarget
    # The tick cannot build on demand, so its loop comes from the supply.
    ct.setLoopBuilder(mockBuildLoopFailing())
    await ct.serveTick()
    check sent[] == @[@[1.byte]]

  asyncTest "a held loop whose records grow too old is replaced in the supply":
    let sent = new seq[seq[byte]]
    let ct = newManualClock(withSupply = true, epoch = 1)
    # Beyond the proof allowance, P / R_node = 100 ms, so the supply holds it.
    let staleAt = Moment.now() + 1.seconds
    ct.setLoopBuilder(mockBuildLoop(nil, Opt.some(staleAt), @[1.byte]))
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    checkUntilTimeout:
      ct.loopSupply.len == ct.supplyTarget
    ct.setLoopBuilder(mockBuildLoop(nil, Opt.none(Moment), @[2.byte]))
    checkUntilTimeout:
      ct.loopSupply.len == ct.supplyTarget and
        ct.loopSupply.allIt(it.packet == @[2.byte])
    # The tick cannot build on demand, so its loop comes from the refilled
    # supply.
    ct.setLoopBuilder(mockBuildLoopFailing())
    await ct.serveTick()
    check sent[] == @[@[2.byte]]

  asyncTest "a tick does not carry a held loop whose records are too old":
    let sent = new seq[seq[byte]]
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop(nil, Opt.none(Moment), @[2.byte]))
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    ct.loopSupply.addLast(makeReady(@[1.byte], Opt.some(Moment.now() - 1.seconds)))
    await ct.serveTick()
    check sent[] == @[@[2.byte]]

  asyncTest "stop clears the loop supply":
    let ct = newManualClock(withSupply = true, epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()
    checkUntilTimeout:
      ct.loopSupply.len == ct.supplyTarget
    await ct.stop()
    check ct.loopSupply.len == 0

  asyncTest "a loop build that gives no usable packet is retried after the backoff":
    let builds = new int
    let ct = newManualClock(withSupply = true, epoch = 1)
    # The retry waits one tick mean, which the manual clock sets to 100 weeks.
    ct.loopBuildRetryBackoff = 10.milliseconds
    let agedOut = Opt.some(Moment.now() - 1.seconds)
    ct.setLoopBuilder(mockBuildLoop(builds, agedOut))
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()
    defer:
      await ct.stop()

    checkUntilTimeout:
      builds.atLeast(2)

  asyncTest "with a supply target of 0 only ticks build loops":
    let sent = new seq[seq[byte]]
    let builds = new int
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop(builds))
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    # `start` has run the supply loop up to its first wait.
    check:
      not ct.supplyLoop.finished
      builds[] == 0
    await ct.serveTick()
    await ct.serveTick()
    # The ticks woke the supply loop, so give it a few turns.
    await sleepAsync(50.milliseconds)
    check:
      builds[] == 2
      sent[].len == 2
      ct.loopSupply.len == 0

  asyncTest "a withdrawn origination does not take a tick":
    let sent = new seq[seq[byte]]
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop(nil, Opt.none(Moment), @[0.byte]))
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    var queued: seq[OriginationFuture]
    for payload in 1'u8 .. 4'u8:
      queued.add(ct.submit(makeReady(@[payload])).expect("submitted"))
    ct.withdraw(queued[1])
    check ct.queue.len == 3
    for _ in 0 ..< 3:
      await ct.serveTick()
    # The others keep their order.
    check sent[] == @[@[1.byte], @[3.byte], @[4.byte]]

  asyncTest "stop fails queued originations":
    let ct = newManualClock()
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()

    let fut = ct.submit(makeReady(@[1.byte])).expect("submitted")
    await ct.stop()
    let res = await fut.wait(2.seconds)
    check:
      res.isErr
      ct.queue.len == 0

  asyncTest "stop fails queued originations before a proof that ignores cancellation ends":
    let ct = newManualClock(epoch = 1)
    let gate = newAsyncEvent()
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    ct.setProofGenerator(
      proc(
          packet: seq[byte], epoch: uint64
      ): Future[Result[seq[byte], string]] {.async: (raises: [CancelledError]).} =
        await noCancel gate.wait()
        return ok(packet)
    )
    await ct.start()
    discard ct.submit(makeReady(@[1.byte])).expect("submitted")
    let waiting = ct.submit(makeReady(@[2.byte])).expect("submitted")
    ct.pendingTicks += 1
    ct.tickEvent.fire()
    checkUntilTimeout:
      ct.queue.len == 1

    let stopping = ct.stop()
    check:
      (await waiting.wait(2.seconds)).error == "Cover traffic stopped"
      not stopping.finished
    gate.fire()
    await stopping.wait(2.seconds)

  asyncTest "held loops outlast an epoch change":
    let ct = newManualClock(withSupply = true, epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()
    defer:
      await ct.stop()

    checkUntilTimeout:
      ct.loopSupply.len == ct.supplyTarget
    # A loop is proved at its tick, so it does not belong to an epoch (Mix
    # Cover Traffic spec §4.3).
    ct.onEpochChange(2)
    check ct.loopSupply.len == ct.supplyTarget

  asyncTest "held loops are used and refilled":
    let sent = new seq[seq[byte]]
    let builds = new int
    let ct = newManualClock(withSupply = true, epoch = 1)
    ct.setLoopBuilder(mockBuildLoop(builds))
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    checkUntilTimeout:
      ct.loopSupply.len == ct.supplyTarget
    let builtBefore = builds[]
    await ct.serveTick()
    check:
      sent[].len == 1
      builds[] == builtBefore # the tick did not build on demand
    checkUntilTimeout:
      ct.loopSupply.len == ct.supplyTarget

  asyncTest "start is idempotent and the clock runs again after stop":
    let sent = new seq[seq[byte]]
    let ct = newFastClock()
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(sent))
    check not ct.running

    await ct.start()
    let clockLoop = ct.clockLoop
    await ct.start()
    check:
      ct.running
      ct.clockLoop == clockLoop
    checkUntilTimeout:
      sent[].len >= 2

    await ct.stop()
    check not ct.running
    let stoppedAt = sent[].len
    await sleepAsync(50.milliseconds) # several tick means, to show none fire
    check sent[].len == stoppedAt

    await ct.start()
    defer:
      await ct.stop()
    checkUntilTimeout:
      sent[].len >= stoppedAt + 2

  asyncTest "a start while a stop is in progress starts loops the next stop ends":
    let gate = newAsyncEvent()
    let ct = newFastClock()
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(gatedSendPacket(gate))
    await ct.start()

    let stopping = ct.stop()
    await ct.start()
    await stopping.wait(2.seconds)
    check:
      ct.running
      not ct.tickLoop.isNil

    # Every write waits on the gate, so the next stop must end the write that
    # carries this message.
    let fut = ct.submit(makeReady(@[1.byte])).expect("submitted")
    checkUntilTimeout:
      ct.queue.len == 0 and ct.writes.len > 0
    await ct.stop()
    let res = await fut.wait(2.seconds)
    check:
      not ct.running
      res.isErr
      res.error == "Cover traffic stopped"

  asyncTest "a stop during a stop also ends a run started in between":
    let ct = newManualClock()
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()

    let first = ct.stop()
    let starting = ct.start()
    let second = ct.stop()
    await allFutures(first, starting, second).wait(2.seconds)
    check not ct.running

  asyncTest "a cancelled start does not cancel the stop it waits for":
    let ct = newManualClock()
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()

    let stopping = ct.stop()
    let cancelledStart = ct.start()
    await cancelledStart.cancelAndWait()
    await ct.start()
    await stopping.wait(2.seconds)
    defer:
      await ct.stop()
    check ct.running

  asyncTest "stop ends a tick's write in flight and fails its origination":
    let gate = newAsyncEvent()
    let ct = newFastClock()
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(gatedSendPacket(gate))
    await ct.start()

    # Every write waits on the gate, so the message's write is in flight once a
    # tick has taken it and started a write.
    let fut = ct.submit(makeReady(@[1.byte])).expect("submitted")
    checkUntilTimeout:
      ct.queue.len == 0 and ct.writes.len > 0
    await ct.stop()
    let res = await fut.wait(2.seconds)
    check:
      res.isErr
      res.error == "Cover traffic stopped"
      ct.writes.len == 0

  asyncTest "a tick whose proof finishes after a stop starts no write and fails its origination":
    let gate = newAsyncEvent()
    let proofs = new int
    let sent = new seq[seq[byte]]
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(sent))
    ct.setProofGenerator(gatedProver(gate, proofs))
    await ct.start()

    let fut = ct.submit(makeReady(@[1.byte])).expect("submitted")
    # The tick takes the message and waits on the gate in its proof.
    let tick = ct.serveTick()
    check ct.queue.len == 0
    await ct.stop()
    gate.fire()
    await tick.wait(2.seconds)
    let res = await fut.wait(2.seconds)
    check:
      proofs[] == 1
      sent[].len == 0
      ct.writes.len == 0
      res.isErr
      res.error == "Cover traffic stopped"

  asyncTest "a loop tick whose proof finishes after a stop starts no write":
    let gate = newAsyncEvent()
    let proofs = new int
    let sent = new seq[seq[byte]]
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(sent))
    ct.setProofGenerator(gatedProver(gate, proofs))
    await ct.start()

    # The tick builds a loop and waits on the gate in its proof.
    let tick = ct.serveTick()
    await ct.stop()
    gate.fire()
    await tick.wait(2.seconds)
    check:
      proofs[] == 1
      sent[].len == 0
      ct.writes.len == 0

  asyncTest "a stop cancels the proof of the tick being served and fails its origination":
    let gate = newAsyncEvent()
    let proofs = new int
    let cancelled = new bool
    let sent = new seq[seq[byte]]
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(sent))
    ct.setProofGenerator(gatedProver(gate, proofs, cancelled))
    await ct.start()

    let fut = ct.submit(makeReady(@[1.byte])).expect("submitted")
    # A tick fires as the clock would fire it, and its proof waits on the gate.
    ct.pendingTicks += 1
    ct.tickEvent.fire()
    checkUntilTimeout:
      ct.queue.len == 0
    await ct.stop()
    let res = await fut.wait(2.seconds)
    check:
      res.isErr
      res.error == "Cover traffic stopped"
      cancelled[]
      proofs[] == 0
      sent[].len == 0

  asyncTest "a tick cancelled while it builds a loop returns its slot":
    let gate = newAsyncEvent()
    let builds = new int
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(gatedBuildLoop(gate, builds, makeReady(@[1.byte])))
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()
    defer:
      await ct.stop()

    let tick = ct.serveTick()
    checkUntilTimeout:
      builds[] == 1
    await tick.cancelAndWait()
    check ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare

  asyncTest "a held build gate stops rebuilds and loop builds until it is released":
    # Mix Cover Traffic spec §9.1.
    let builds = new int
    let rebuilds = new int
    let ct = newManualClock(withSupply = true, epoch = 1)
    ct.setLoopBuilder(mockBuildLoop(builds))
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    let releaseGate = newAsyncEvent()
    let holding = ct.holdBuildGate(releaseGate)
    await ct.start()
    defer:
      await ct.stop()

    # Within the proof allowance, P / R_node = 100 ms, so it is due at once.
    let aging = makeReady(@[1.byte], Opt.some(Moment.now() + 50.milliseconds))
    let rebuild = mockRebuild(makeReady(@[2.byte]), rebuilds)
    discard ct.submit(aging, Opt.some(rebuild)).expect("submitted")
    # Nothing marks a build that does not happen, so give them a few turns.
    await sleepAsync(50.milliseconds)
    check:
      builds[] == 0
      rebuilds[] == 0

    releaseGate.fire()
    await holding.wait(2.seconds)
    checkUntilTimeout:
      builds.atLeast(1)
      rebuilds[] == 1

  asyncTest "a queued message whose records grow too old is rebuilt in place":
    let sent = new seq[seq[byte]]
    let rebuilds = new int
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    let rebuild = mockRebuild(makeReady(@[2.byte]), rebuilds)
    # Beyond the proof allowance, P / R_node = 100 ms, so it starts ready.
    let aging = makeReady(@[1.byte], Opt.some(Moment.now() + 300.milliseconds))
    let first = ct.submit(aging, Opt.some(rebuild)).expect("submitted")
    let second = ct.submit(makeReady(@[3.byte])).expect("submitted")

    checkUntilTimeout:
      rebuilds[] == 1
    await ct.serveTick()
    await ct.serveTick()
    check:
      (await first.wait(2.seconds)).isOk
      (await second.wait(2.seconds)).isOk
      # The rebuilt packet kept its place ahead of the second message.
      sent[] == @[@[2.byte], @[3.byte]]

  asyncTest "a queued message that cannot be rebuilt fails and leaves the queue":
    let sent = new seq[seq[byte]]
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    let stale = makeReady(@[1.byte], Opt.some(Moment.now() - 1.seconds))
    let first = ct.submit(stale, Opt.some(mockRebuildFailing())).expect("submitted")
    let second = ct.submit(makeReady(@[2.byte])).expect("submitted")
    let res = await first.wait(2.seconds)
    check:
      res.isErr
      res.error == "Failed to rebuild: mock build failure"
      ct.queue.len == 1
    await ct.serveTick()
    check:
      (await second.wait(2.seconds)).isOk
      sent[] == @[@[2.byte]]

  asyncTest "a queued message whose records grow too old without a rebuild fails":
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()
    defer:
      await ct.stop()

    let agedOut = Opt.some(Moment.now() - 1.seconds)
    let fut = ct.submit(makeReady(@[1.byte], agedOut)).expect("submitted")
    let res = await fut.wait(2.seconds)
    check:
      res.isErr
      res.error == "Records grew too old while queued"
      ct.queue.len == 0

  asyncTest "the proof allowance follows the slot total":
    # P / R_node is 10 s for 100 slots and 100 s for 10.
    for (totalSlots, accepted) in [(100, true), (10, false)]:
      let ct = PoissonRateCoverTraffic.new(
        rng = rng(),
        totalSlots = 10,
        baseSlots = 10,
        epochDuration = 1000.seconds,
        tickMean = 100.weeks,
      )
      ct.supplyTarget = 0
      ct.useExternalEpochs()
      ct.setProofGenerator(passThroughProver())
      ct.setLoopBuilder(mockBuildLoop())
      ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
      ct.slotPool.setTotalSlots(totalSlots)
      await ct.start()

      let staleAt = Opt.some(Moment.now() + 50.seconds)
      let fut = ct.submit(makeReady(@[1.byte], staleAt)).expect("submitted")
      await ct.serveTick()
      check (await fut.wait(2.seconds)).isOk == accepted
      await ct.stop()

  asyncTest "a queued message whose rebuild is still too old fails":
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()
    defer:
      await ct.stop()

    let agedOut = Opt.some(Moment.now() - 1.seconds)
    let fut = ct
      .submit(
        makeReady(@[1.byte], agedOut),
        Opt.some(mockRebuild(makeReady(@[2.byte], agedOut))),
      )
      .expect("submitted")
    let res = await fut.wait(2.seconds)
    check:
      res.isErr
      res.error == "Failed to rebuild: Records too old for a tick"
      ct.queue.len == 0

  asyncTest "a tick leaves a too-old head in place and carries a loop":
    let sent = new seq[seq[byte]]
    let rebuilds = new int
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop(nil, Opt.none(Moment), @[0.byte]))
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    let agedOut = Opt.some(Moment.now() - 1.seconds)
    let fut = ct
      .submit(
        makeReady(@[1.byte], agedOut),
        Opt.some(mockRebuild(makeReady(@[2.byte]), rebuilds)),
      )
      .expect("submitted")
    # The rebuild loop runs only once the test yields, so the tick finds the
    # head still too old.
    await ct.serveTick()
    check:
      sent[] == @[@[0.byte]]
      ct.queue.len == 1
      not fut.finished
    checkUntilTimeout:
      rebuilds[] == 1

  asyncTest "a tick passes over a too-old message to the next ready one":
    let sent = new seq[seq[byte]]
    let rebuilds = new int
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop(nil, Opt.none(Moment), @[0.byte]))
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    let agedOut = Opt.some(Moment.now() - 1.seconds)
    let stale = ct
      .submit(
        makeReady(@[1.byte], agedOut),
        Opt.some(mockRebuild(makeReady(@[2.byte]), rebuilds)),
      )
      .expect("submitted")
    let ready = ct.submit(makeReady(@[3.byte])).expect("submitted")
    let last = ct.submit(makeReady(@[4.byte])).expect("submitted")
    # The rebuild loop runs only once the test yields, so the tick finds the
    # head still too old.
    await ct.serveTick()
    check:
      sent[] == @[@[3.byte]]
      ct.queue.len == 2
      not stale.finished
    # The rebuilt head and the message behind the one taken keep their places.
    checkUntilTimeout:
      rebuilds[] == 1
    await ct.serveTick()
    await ct.serveTick()
    check:
      (await ready.wait(2.seconds)).isOk
      (await stale.wait(2.seconds)).isOk
      (await last.wait(2.seconds)).isOk
      sent[] == @[@[3.byte], @[2.byte], @[4.byte]]

  asyncTest "a tick passes over a message that would grow too old during its proof":
    let sent = new seq[seq[byte]]
    let rebuilds = new int
    # P / R_node = 10 s / 3: the mean proving time that Mix Cover Traffic
    # spec §5.1 allows.
    let ct = newManualClock(totalSlots = PathLength, epoch = 1)
    ct.setLoopBuilder(mockBuildLoop(nil, Opt.none(Moment), @[0.byte]))
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    let agingOut = Opt.some(Moment.now() + 2.seconds)
    let aging = ct
      .submit(
        makeReady(@[1.byte], agingOut),
        Opt.some(mockRebuild(makeReady(@[2.byte]), rebuilds)),
      )
      .expect("submitted")
    let ready = ct.submit(makeReady(@[3.byte])).expect("submitted")
    await ct.serveTick()
    check:
      (await ready.wait(1.seconds)).isOk
      sent[] == @[@[3.byte]]
      not aging.finished
    checkUntilTimeout:
      rebuilds[] == 1

  asyncTest "a tick's proof is made for the epoch of its slot":
    let gate = newAsyncEvent()
    let provedFor = new seq[uint64]
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(gatedBuildLoop(gate, new int, makeReady(@[1.byte])))
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    ct.setProofGenerator(
      proc(
          packet: seq[byte], epoch: uint64
      ): Future[Result[seq[byte], string]] {.async: (raises: [CancelledError]).} =
        provedFor[].add(epoch)
        return ok(packet)
    )
    await ct.start()
    defer:
      await ct.stop()

    # The tick claims its slot in epoch 1, and its loop is built in epoch 2.
    let tick = ct.serveTick()
    ct.onEpochChange(2)
    gate.fire()
    await tick.wait(2.seconds)
    check provedFor[] == @[1'u64]

  asyncTest "a message withdrawn while its rebuild waits for the gate is not rebuilt":
    let withdrawnRebuilds = new int
    let keptRebuilds = new int
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    let releaseGate = newAsyncEvent()
    let holding = ct.holdBuildGate(releaseGate)
    await ct.start()
    defer:
      await ct.stop()

    let stale = makeReady(@[1.byte], Opt.some(Moment.now() - 1.seconds))
    let fresh = makeReady(@[2.byte])
    let withdrawn = ct
      .submit(stale, Opt.some(mockRebuild(fresh, withdrawnRebuilds)))
      .expect("submitted")
    let withdrawnPlain = ct.submit(stale).expect("submitted")
    discard
      ct.submit(stale, Opt.some(mockRebuild(fresh, keptRebuilds))).expect("submitted")
    # Nothing marks a rebuild that waits for the gate, so give it a few turns.
    await sleepAsync(50.milliseconds)
    ct.withdraw(withdrawn)
    ct.withdraw(withdrawnPlain)
    releaseGate.fire()
    await holding.wait(2.seconds)
    # The queue is handled in order, so the withdrawn ones would come first.
    checkUntilTimeout:
      keptRebuilds[] == 1
    check:
      withdrawnRebuilds[] == 0
      not withdrawnPlain.finished

  asyncTest "a queued message is rebuilt each time its records grow too old":
    let rebuilds = new int
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()
    defer:
      await ct.stop()

    let agedOut = Opt.some(Moment.now() - 1.seconds)
    # Beyond the proof allowance, P / R_node = 100 ms, so the first rebuild holds.
    let aging = Opt.some(Moment.now() + 400.milliseconds)
    discard ct
      .submit(
        makeReady(@[1.byte], agedOut),
        Opt.some(mockRebuild(makeReady(@[2.byte], aging), rebuilds)),
      )
      .expect("submitted")
    checkUntilTimeout:
      rebuilds[] == 2

  asyncTest "a tick wakes the rebuild of a message that a lower R_node made too old":
    let rebuilds = new int
    # P / R_node is 10 s for 100 slots and 100 s for 10.
    let ct = PoissonRateCoverTraffic.new(
      rng = rng(),
      totalSlots = 100,
      baseSlots = 10,
      epochDuration = 1000.seconds,
      tickMean = 100.weeks,
    )
    ct.supplyTarget = 0
    ct.useExternalEpochs()
    ct.setProofGenerator(passThroughProver())
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()
    defer:
      await ct.stop()

    let aging = makeReady(@[1.byte], Opt.some(Moment.now() + 50.seconds))
    let rebuild = mockRebuild(makeReady(@[2.byte]), rebuilds)
    discard ct.submit(aging, Opt.some(rebuild)).expect("submitted")
    # Lets the rebuild loop go back to sleep until the old deadline.
    await sleepAsync(50.milliseconds)
    ct.slotPool.setNextTotalSlots(10)
    ct.onEpochChange(1)
    check rebuilds[] == 0
    await ct.serveTick()
    checkUntilTimeout:
      rebuilds[] == 1

  asyncTest "every held loop is replaced once its own records grow too old":
    let builds = new int
    let ct = newManualClock(withSupply = true, epoch = 1)
    ct.supplyTarget = 2
    let started = Moment.now()
    ct.setLoopBuilder(
      proc(): Future[Result[ReadyPacket, string]] {.async: (raises: [CancelledError]).} =
        inc builds[]
        let build = builds[]
        if build > 2:
          return ok(makeReady(@[2.byte]))
        # The first two loops grow too old 300 ms apart.
        return ok(makeReady(@[1.byte], Opt.some(started + (300 * build).milliseconds)))
    )
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()
    defer:
      await ct.stop()

    checkUntilTimeout:
      ct.loopSupply.len == 2 and ct.loopSupply.allIt(it.packet == @[2.byte])

  asyncTest "other work runs between successive loop builds":
    # Mix Cover Traffic spec §9.1.
    let builds = new int
    let ct = newManualClock(withSupply = true, epoch = 1)
    ct.supplyTarget = 3
    ct.setLoopBuilder(mockBuildLoop(builds))
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()
    defer:
      await ct.stop()

    # `start` runs the supply loop until it first yields.
    check builds[] == 1
    checkUntilTimeout:
      ct.loopSupply.len == 3

  asyncTest "a loop build that gives no usable packet waits for the backoff":
    let builds = new int
    # The backoff is one tick mean, which the manual clock sets to 100 weeks.
    let ct = newManualClock(withSupply = true, epoch = 1)
    let agedOut = Opt.some(Moment.now() - 1.seconds)
    ct.setLoopBuilder(mockBuildLoop(builds, agedOut))
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()
    defer:
      await ct.stop()

    # Nothing marks a build that does not happen, so give it a few turns.
    await sleepAsync(50.milliseconds)
    check:
      builds[] == 1
      ct.loopSupply.len == 0

  asyncTest "a sender that gives up during its write leaves the clock running":
    let gate = newAsyncEvent()
    let sends = new int
    let ct = newManualClock(epoch = 1)
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(gatedSendPacket(gate, sends))
    await ct.start()
    defer:
      await ct.stop()

    let fut = ct.submit(makeReady(@[1.byte])).expect("submitted")
    await ct.serveTick()
    check sends[] == 1
    await fut.cancelAndWait()
    gate.fire()
    checkUntilTimeout:
      ct.writes.len == 0
    await ct.serveTick()
    check sends[] == 2

  asyncTest "external epochs replace the internal epoch timer":
    let ct = newManualClock()
    ct.setLoopBuilder(mockBuildLoop())
    ct.setPacketSender(mockSendPacket(new seq[seq[byte]]))
    await ct.start()
    defer:
      await ct.stop()

    check ct.epochTimerLoop.isNil

  asyncTest "a tick does not send a loop built from records already too old":
    let sent = new seq[seq[byte]]
    let ct = newManualClock(epoch = 1)
    let agedOut = Opt.some(Moment.now() - 1.seconds)
    ct.setLoopBuilder(mockBuildLoop(nil, agedOut))
    ct.setPacketSender(mockSendPacket(sent))
    await ct.start()
    defer:
      await ct.stop()

    await ct.serveTick()
    check sent[].len == 0
