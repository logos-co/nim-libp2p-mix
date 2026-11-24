# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos
import metrics, results
import libp2p_mix/[cover_traffic, mix_metrics, serialization, spam_protection]
import libp2p/[multiaddress, peerid]
import libp2p/crypto/[crypto, secp]
import ./tools/[unittest, crypto]

proc makePeerInfo(): (PeerId, MultiAddress) =
  let kp = SkKeyPair.random(rng())
  let pubKeyProto = PublicKey(scheme: Secp256k1, skkey: kp.pubkey)
  let pid = PeerId.init(pubKeyProto).expect("PeerId init")
  let ma = MultiAddress.init("/ip4/127.0.0.1/tcp/5000").tryGet()
  (pid, ma)

proc mockBuildCoverPacket(): BuildCoverPacketProc =
  let (pid, ma) = makePeerInfo()
  return proc(
      epoch: uint64
  ): Future[Result[CoverPacketBuild, string]] {.async: (raises: [CancelledError]).} =
    return ok(
      CoverPacketBuild(
        packet: newSeq[byte](PacketSize),
        firstHopPeerId: pid,
        firstHopAddr: ma,
        proofToken: @[0x42.byte],
      )
    )

proc mockBuildCoverPacketNoToken(): BuildCoverPacketProc =
  ## A build with no proof, as for a provider that proves cover at transmission.
  let (pid, ma) = makePeerInfo()
  return proc(
      epoch: uint64
  ): Future[Result[CoverPacketBuild, string]] {.async: (raises: [CancelledError]).} =
    return ok(
      CoverPacketBuild(
        packet: newSeq[byte](PacketSize), firstHopPeerId: pid, firstHopAddr: ma
      )
    )

proc mockProofAtSend(proved: AsyncEvent): GenerateAndAppendCoverProofProc =
  ## Proves at transmission with the token 0x55, and fires `proved`.
  return proc(
      packet: seq[byte], epoch: uint64
  ): Future[Result[CoverProofResult, string]] {.async: (raises: [CancelledError]).} =
    proved.fire()
    return ok(CoverProofResult(packet: packet, proofToken: @[0x55.byte]))

proc mockPendingProofAtSend(started: AsyncEvent): GenerateAndAppendCoverProofProc =
  ## Starts a proof at transmission that never finishes, and fires `started`.
  return proc(
      packet: seq[byte], epoch: uint64
  ): Future[Result[CoverProofResult, string]] {.async: (raises: [CancelledError]).} =
    started.fire()
    await newAsyncEvent().wait()
    return ok(CoverProofResult(packet: packet, proofToken: @[0x55.byte]))

proc mockGatedProofAtSend(started, gate: AsyncEvent): GenerateAndAppendCoverProofProc =
  ## Starts a proof at transmission, fires `started`, and finishes with the token
  ## 0x66 when `gate` fires.
  return proc(
      packet: seq[byte], epoch: uint64
  ): Future[Result[CoverProofResult, string]] {.async: (raises: [CancelledError]).} =
    started.fire()
    await gate.wait()
    return ok(CoverProofResult(packet: packet, proofToken: @[0x66.byte]))

proc mockBuildCoverPacketFailing(): BuildCoverPacketProc =
  return proc(
      epoch: uint64
  ): Future[Result[CoverPacketBuild, string]] {.async: (raises: [CancelledError]).} =
    return err("mock build failure")

proc mockSendCoverPacket(sentPackets: ref seq[seq[byte]]): SendCoverPacketProc =
  return proc(
      peerId: PeerId, multiAddr: MultiAddress, packet: seq[byte], epoch: uint64
  ): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
    sentPackets[].add(packet)
    return ok()

proc mockReclaimProofToken(reclaimed: ref seq[seq[byte]]): ReclaimProofTokenProc =
  return proc(token: seq[byte]) {.gcsafe, raises: [].} =
    reclaimed[].add(token)

proc mockSendCoverPacketFailing(): SendCoverPacketProc =
  return proc(
      peerId: PeerId, multiAddr: MultiAddress, packet: seq[byte], epoch: uint64
  ): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
    return err("mock send failure")

suite "SlotPool":
  test "exhaustion returns false for both claim types":
    let pool = SlotPool.new(2)
    check pool.claimSlot().success == true
    check pool.claimSlotForCover() == true
    check pool.claimSlot().success == false
    check pool.claimSlotForCover() == false

  test "unclaimSlot refunds a claim from the current epoch":
    let pool = SlotPool.new(2)
    pool.beginEpoch(1)
    discard pool.claimSlot()
    pool.unclaimSlot(claimEpoch = 1)
    check pool.nonCoverClaimed == 0
    pool.unclaimSlot(claimEpoch = 1)
    check pool.nonCoverClaimed == 0

  test "unclaimSlot ignores a claim from an earlier epoch":
    let pool = SlotPool.new(2)
    pool.beginEpoch(1)
    discard pool.claimSlot()
    pool.beginEpoch(2)
    discard pool.claimSlot()
    pool.unclaimSlot(claimEpoch = 1)
    check pool.nonCoverClaimed == 1

  test "beginEpoch refills pool and clears stale packets":
    let pool = SlotPool.new(10)
    let (pid, ma) = makePeerInfo()
    discard pool.claimSlot()
    discard pool.claimSlotForCover()
    pool.addPacket(
      CoverPacket(packet: @[1.byte], firstHopPeerId: pid, firstHopAddr: ma)
    )
    pool.beginEpoch(42)
    check:
      pool.epoch == 42
      pool.availableSlots == 10
      pool.coverClaimed == 0
      pool.nonCoverClaimed == 0
      pool.queuedCount == 0 # Stale packets cleared on epoch change

  test "claimSlot takes free slots before reclaiming queued cover":
    let pool = SlotPool.new(3)
    let (pid, ma) = makePeerInfo()
    pool.addPacket(
      CoverPacket(
        packet: @[0xAA.byte],
        firstHopPeerId: pid,
        firstHopAddr: ma,
        proofToken: @[0x01.byte],
      )
    )
    pool.addPacket(
      CoverPacket(
        packet: @[0xBB.byte],
        firstHopPeerId: pid,
        firstHopAddr: ma,
        proofToken: @[0x02.byte],
      )
    )
    # One free slot (3 available, 2 committed to the queue): no discard
    let c1 = pool.claimSlot()
    check c1.success == true
    check c1.reclaimedToken.len == 0
    check pool.queuedCount == 2
    # No free slots left: the queue head is discarded and its token returned
    let c2 = pool.claimSlot()
    check c2.success == true
    check c2.reclaimedToken == @[0x01.byte]
    check pool.queuedCount == 1
    check pool.dequeue().get().packet == @[0xBB.byte]

  test "addPacket fails when no free slot backs it":
    let pool = SlotPool.new(2)
    let (pid, ma) = makePeerInfo()
    let pkt = CoverPacket(packet: @[0xCC.byte], firstHopPeerId: pid, firstHopAddr: ma)
    check pool.addPacket(pkt) == true
    check pool.addPacket(pkt) == true
    check pool.addPacket(pkt) == false # queue may not exceed available slots
    check pool.queuedCount == 2

  test "mixed traffic draws from same pool":
    let pool = SlotPool.new(3)
    check pool.claimSlot().success == true
    check pool.claimSlotForCover() == true
    check pool.claimSlot().success == true
    check pool.claimSlot().success == false
    check pool.claimSlotForCover() == false
    check:
      pool.nonCoverClaimed == 2
      pool.coverClaimed == 1

suite "ConstantRateCoverTraffic cover_rate_fraction":
  test "configured path length controls scheduling and automatic precompute batches":
    check ConstantRateCoverTraffic.new().pathLength == DefaultPathLength
    for length in MinPathLength .. MaxPathLength:
      let ct = ConstantRateCoverTraffic.new(
        totalSlots = 1000,
        epochDuration = 1000.seconds,
        coverRateFraction = 1.0,
        pathLength = length,
      )
      check CoverTraffic(ct).pathLength == length
      check ct.emissionInterval == (1 + length).seconds
      check ct.precomputeBatchSize == (1000 div (1 + length)) div 10
      check not compiles(ct.pathLength = 4)
    for length in [low(int), -1, 0, MinPathLength - 1, MaxPathLength + 1, high(int)]:
      expect AssertionDefect:
        discard ConstantRateCoverTraffic.new(pathLength = length)

  test "emissionInterval follows ((1+L)*P)/(f*R) formula":
    # L=3, P=100s, R=100:
    #   f=1.0 → 400s / 100 = 4s
    #   f=0.5 → 400s / 50 = 8s (2× the f=1.0 interval)
    #   f=0.7 (default) → between the two; exact value depends on
    #     platform float-to-int rounding of 100.0 * 0.7.
    let ctFull = ConstantRateCoverTraffic.new(
      totalSlots = 100, epochDuration = 100.seconds, coverRateFraction = 1.0
    )
    let ctDefault =
      ConstantRateCoverTraffic.new(totalSlots = 100, epochDuration = 100.seconds)
    let ctHalf = ConstantRateCoverTraffic.new(
      totalSlots = 100, epochDuration = 100.seconds, coverRateFraction = 0.5
    )
    check:
      ctFull.emissionInterval == 4.seconds
      ctHalf.emissionInterval == 8.seconds
      ctHalf.emissionInterval == ctFull.emissionInterval * 2
      ctFull.emissionInterval < ctDefault.emissionInterval
      ctDefault.emissionInterval < ctHalf.emissionInterval

  test "precomputeBatchSize respects cover_rate_fraction":
    let ctFull = ConstantRateCoverTraffic.new(
      totalSlots = 100,
      epochDuration = 60.seconds,
      coverRateFraction = 1.0,
      enablePrecomputation = true,
    )
    let ctDefault = ConstantRateCoverTraffic.new(
      totalSlots = 100, epochDuration = 60.seconds, enablePrecomputation = true
    )
    check ctFull.precomputeBatchSize >= ctDefault.precomputeBatchSize

  test "precomputeBatchSize rejects negative values":
    expect AssertionDefect:
      discard ConstantRateCoverTraffic.new(totalSlots = 10, precomputeBatchSize = -1)

  test "cover_rate_fraction range validation":
    # Valid boundary and interior values
    check ConstantRateCoverTraffic.new(totalSlots = 10, coverRateFraction = 1.0).coverRateFraction ==
      1.0
    check ConstantRateCoverTraffic.new(totalSlots = 10, coverRateFraction = 0.5).coverRateFraction ==
      0.5
    # Invalid: <= 0 or > 1 must be rejected
    for invalid in [0.0, -0.1, 1.01, 2.0]:
      expect AssertionDefect:
        discard
          ConstantRateCoverTraffic.new(totalSlots = 10, coverRateFraction = invalid)

  test "small cover_rate_fraction still yields at least 1 slot":
    # With R=10 and f=0.05, f*R = 0.5 → rounds to 0, clamp to 1
    let ct = ConstantRateCoverTraffic.new(
      totalSlots = 10, epochDuration = 4.seconds, coverRateFraction = 0.05
    )
    # emissionInterval = 4s * 4 / 1 = 16s
    check ct.emissionInterval == 16.seconds

suite "ConstantRateCoverTraffic":
  test "emission sends packet and claims slot":
    let sentPackets = new seq[seq[byte]]
    sentPackets[] = @[]

    let ct = ConstantRateCoverTraffic.new(totalSlots = 10, epochDuration = 1.seconds)
    ct.setCoverPacketBuilder(mockBuildCoverPacket())
    ct.setCoverPacketSender(mockSendCoverPacket(sentPackets))
    ct.onEpochChange(1)

    waitFor ct.emitCoverPacket()
    check sentPackets[].len == 1
    check ct.slotPool.coverClaimed == 1

  test "emission stops when exhausted, resumes after epoch change":
    let sentPackets = new seq[seq[byte]]
    sentPackets[] = @[]

    let ct = ConstantRateCoverTraffic.new(totalSlots = 1, epochDuration = 1.seconds)
    ct.setCoverPacketBuilder(mockBuildCoverPacket())
    ct.setCoverPacketSender(mockSendCoverPacket(sentPackets))
    ct.onEpochChange(1)

    waitFor ct.emitCoverPacket()
    check sentPackets[].len == 1

    waitFor ct.emitCoverPacket()
    check sentPackets[].len == 1

    ct.onEpochChange(2)
    waitFor ct.emitCoverPacket()
    check sentPackets[].len == 2

  test "build failure does not crash emission and returns slot":
    let ct = ConstantRateCoverTraffic.new(totalSlots = 10, epochDuration = 1.seconds)
    ct.setCoverPacketBuilder(mockBuildCoverPacketFailing())
    ct.setCoverPacketSender(mockSendCoverPacket(new seq[seq[byte]]))
    ct.onEpochChange(1)

    waitFor ct.emitCoverPacket()
    check ct.slotPool.coverClaimed == 0 # Slot returned on build failure

  test "send failure does not crash emission":
    let ct = ConstantRateCoverTraffic.new(totalSlots = 10, epochDuration = 1.seconds)
    ct.setCoverPacketBuilder(mockBuildCoverPacket())
    ct.setCoverPacketSender(mockSendCoverPacketFailing())
    ct.onEpochChange(1)

    waitFor ct.emitCoverPacket()
    check ct.slotPool.coverClaimed == 1

  asyncTest "pre-send delay is applied before emission":
    let sentPackets = new seq[seq[byte]]
    sentPackets[] = @[]

    let ct = ConstantRateCoverTraffic.new(totalSlots = 10, epochDuration = 1.seconds)
    ct.setCoverPacketBuilder(mockBuildCoverPacket())
    ct.setCoverPacketSender(mockSendCoverPacket(sentPackets))
    ct.setSendDelaySampler(
      proc(): Delay {.gcsafe, raises: [].} =
        Delay(60)
    )
    ct.onEpochChange(1)

    let start = Moment.now()
    await ct.emitCoverPacket()
    check (Moment.now() - start) >= 60.milliseconds
    check sentPackets[].len == 1

  asyncTest "on-demand hold overlaps proof generation":
    ## Sequential hold+build would be ~160ms; overlapped is ~max(80,80).
    let sentPackets = new seq[seq[byte]]
    sentPackets[] = @[]
    let (pid, ma) = makePeerInfo()
    let ct = ConstantRateCoverTraffic.new(totalSlots = 10, epochDuration = 1.seconds)
    ct.setCoverPacketBuilder(
      proc(
          epoch: uint64
      ): Future[Result[CoverPacketBuild, string]] {.async: (raises: [CancelledError]).} =
        await sleepAsync(80.milliseconds)
        return ok(
          CoverPacketBuild(
            packet: newSeq[byte](PacketSize),
            firstHopPeerId: pid,
            firstHopAddr: ma,
            proofToken: @[0x42.byte],
          )
        )
    )
    ct.setCoverPacketSender(mockSendCoverPacket(sentPackets))
    ct.setSendDelaySampler(
      proc(): Delay {.gcsafe, raises: [].} =
        Delay(80)
    )
    ct.onEpochChange(1)

    let start = Moment.now()
    await ct.emitCoverPacket()
    let elapsed = Moment.now() - start
    check elapsed >= 80.milliseconds
    check elapsed < 140.milliseconds
    check sentPackets[].len == 1

  asyncTest "packet held across epoch boundary is discarded":
    let sentPackets = new seq[seq[byte]]
    sentPackets[] = @[]
    let holdStarted = newAsyncEvent()

    let ct = ConstantRateCoverTraffic.new(totalSlots = 10, epochDuration = 1.seconds)
    ct.setCoverPacketBuilder(mockBuildCoverPacket())
    ct.setCoverPacketSender(mockSendCoverPacket(sentPackets))
    ct.setSendDelaySampler(
      proc(): Delay {.gcsafe, raises: [].} =
        holdStarted.fire()
        Delay(100)
    )
    ct.onEpochChange(1)

    var reclaimed: seq[seq[byte]]
    ct.setProofTokenReclaimer(
      proc(token: seq[byte]) {.gcsafe, raises: [].} =
        reclaimed.add(token)
    )

    let fut = ct.emitCoverPacket()
    await holdStarted.wait()
    ct.onEpochChange(2)
    await fut
    check sentPackets[].len == 0
    check reclaimed == @[@[0x42.byte]]

  asyncTest "prebuilt packet held across epoch boundary reclaims its token":
    let sentPackets = new seq[seq[byte]]
    sentPackets[] = @[]
    let holdStarted = newAsyncEvent()
    let (pid, ma) = makePeerInfo()

    let ct = ConstantRateCoverTraffic.new(
      totalSlots = 10, epochDuration = 1.seconds, enablePrecomputation = true
    )
    ct.setCoverPacketBuilder(mockBuildCoverPacket())
    ct.setCoverPacketSender(mockSendCoverPacket(sentPackets))
    ct.setSendDelaySampler(
      proc(): Delay {.gcsafe, raises: [].} =
        holdStarted.fire()
        Delay(100)
    )
    ct.onEpochChange(1)
    ct.slotPool.addPacket(
      CoverPacket(
        packet: @[0xAA.byte],
        firstHopPeerId: pid,
        firstHopAddr: ma,
        proofToken: @[0x7A.byte],
      )
    )

    var reclaimed: seq[seq[byte]]
    ct.setProofTokenReclaimer(
      proc(token: seq[byte]) {.gcsafe, raises: [].} =
        reclaimed.add(token)
    )

    let fut = ct.emitCoverPacket()
    await holdStarted.wait()
    ct.onEpochChange(2)
    await fut
    check sentPackets[].len == 0
    check reclaimed == @[@[0x7A.byte]]

  test "epoch change reclaims all queued proof tokens":
    let (pid, ma) = makePeerInfo()
    let ct = ConstantRateCoverTraffic.new(totalSlots = 10, enablePrecomputation = true)
    var reclaimed: seq[seq[byte]]
    ct.setProofTokenReclaimer(
      proc(token: seq[byte]) {.gcsafe, raises: [].} =
        reclaimed.add(token)
    )
    ct.slotPool.addPacket(
      CoverPacket(
        packet: @[1.byte],
        firstHopPeerId: pid,
        firstHopAddr: ma,
        proofToken: @[0x71.byte],
      )
    )
    ct.slotPool.addPacket(
      CoverPacket(
        packet: @[2.byte],
        firstHopPeerId: pid,
        firstHopAddr: ma,
        proofToken: @[0x72.byte],
      )
    )

    ct.onEpochChange(2)

    check reclaimed == @[@[0x71.byte], @[0x72.byte]]
    check ct.slotPool.queuedCount == 0

  asyncTest "precompute epoch race reclaims the built proof token":
    let buildGate = newAsyncEvent()
    var buildPending = false
    var reclaimed: seq[seq[byte]]
    let (pid, ma) = makePeerInfo()
    let ct = ConstantRateCoverTraffic.new(
      totalSlots = 10,
      epochDuration = 1.seconds,
      enablePrecomputation = true,
      useInternalEpochTimer = false,
    )
    ct.setCoverPacketBuilder(
      proc(
          epoch: uint64
      ): Future[Result[CoverPacketBuild, string]] {.async: (raises: [CancelledError]).} =
        buildPending = true
        await buildGate.wait()
        return ok(
          CoverPacketBuild(
            packet: newSeq[byte](PacketSize),
            firstHopPeerId: pid,
            firstHopAddr: ma,
            proofToken: @[0x7B.byte],
          )
        )
    )
    ct.setCoverPacketSender(mockSendCoverPacket(new seq[seq[byte]]))
    ct.setProofTokenReclaimer(
      proc(token: seq[byte]) {.gcsafe, raises: [].} =
        reclaimed.add(token)
    )
    ct.onEpochChange(1)

    await ct.start()
    checkUntilTimeout:
      buildPending
    ct.onEpochChange(2)
    buildGate.fire()
    checkUntilTimeout:
      reclaimed.len == 1
    await ct.stop()

    check reclaimed == @[@[0x7B.byte]]

  asyncTest "start and stop":
    let ct = ConstantRateCoverTraffic.new(
      totalSlots = 10, epochDuration = 100.seconds, useInternalEpochTimer = false
    )
    ct.setCoverPacketBuilder(mockBuildCoverPacket())
    ct.setCoverPacketSender(mockSendCoverPacket(new seq[seq[byte]]))
    ct.onEpochChange(1)

    await ct.start()
    check ct.isRunning == true

    await ct.stop()
    check ct.isRunning == false

  asyncTest "completed emission is removed from pendingEmissions":
    # interval = 100ms * (1+3) / 4 = 100ms
    let gate = newAsyncEvent()
    var first = true
    let ct = ConstantRateCoverTraffic.new(
      totalSlots = 4,
      epochDuration = 100.milliseconds,
      coverRateFraction = 1.0,
      useInternalEpochTimer = false,
    )
    ct.setCoverPacketBuilder(mockBuildCoverPacket())
    ct.setCoverPacketSender(
      proc(
          peerId: PeerId, multiAddr: MultiAddress, packet: seq[byte], epoch: uint64
      ): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
        if first:
          first = false
          await gate.wait()
        return ok()
    )
    ct.onEpochChange(1)

    await ct.start()
    checkUntilTimeout:
      ct.pendingEmissionCount == 1
    gate.fire()
    checkUntilTimeout:
      ct.pendingEmissionCount == 0
    await ct.stop()
    check ct.isRunning == false

  asyncTest "stop cancels in-flight emissions":
    # interval = 100ms * (1+3) / 4 = 100ms
    let sentPackets = new seq[seq[byte]]
    sentPackets[] = @[]
    let ct = ConstantRateCoverTraffic.new(
      totalSlots = 4,
      epochDuration = 100.milliseconds,
      coverRateFraction = 1.0,
      useInternalEpochTimer = false,
    )
    ct.setCoverPacketBuilder(mockBuildCoverPacket())
    ct.setCoverPacketSender(mockSendCoverPacket(sentPackets))
    ct.setSendDelaySampler(
      proc(): Delay {.gcsafe, raises: [].} =
        Delay(10000)
    )
    ct.onEpochChange(1)

    await ct.start()
    checkUntilTimeout:
      ct.pendingEmissionCount > 0
    let t0 = Moment.now()
    await ct.stop()
    check:
      ct.isRunning == false
      ct.pendingEmissionCount == 0
      sentPackets[].len == 0
      (Moment.now() - t0) < 2.seconds

suite "CoverTraffic Pre-computation":
  test "pre-built packets used before on-demand, falls back when empty":
    let sentPackets = new seq[seq[byte]]
    sentPackets[] = @[]

    let ct = ConstantRateCoverTraffic.new(
      totalSlots = 10, epochDuration = 1.seconds, enablePrecomputation = true
    )
    ct.setCoverPacketBuilder(mockBuildCoverPacket())
    ct.setCoverPacketSender(mockSendCoverPacket(sentPackets))
    ct.onEpochChange(1)

    let (pid, ma) = makePeerInfo()
    let prebuiltPacket = @[0xAA.byte]
    ct.slotPool.addPacket(
      CoverPacket(packet: prebuiltPacket, firstHopPeerId: pid, firstHopAddr: ma)
    )

    # First: uses pre-built
    waitFor ct.emitCoverPacket()
    check sentPackets[][0] == prebuiltPacket

    # Second: queue empty, falls back to on-demand
    waitFor ct.emitCoverPacket()
    check sentPackets[][1].len == PacketSize

  test "epoch change clears stale cover packets":
    let ct = ConstantRateCoverTraffic.new(
      totalSlots = 10, epochDuration = 1.seconds, enablePrecomputation = true
    )
    let (pid, ma) = makePeerInfo()
    ct.slotPool.addPacket(
      CoverPacket(packet: @[0xAA.byte], firstHopPeerId: pid, firstHopAddr: ma)
    )
    ct.onEpochChange(2)
    check ct.slotPool.queuedCount == 0 # Stale packets cleared

  test "stale prebuilt proof consumes only one slot":
    ## Verify that when a prebuilt proof is stale, only ONE slot is consumed
    ## (the initial claimSlotForCover), not two.
    let sentPackets = new seq[seq[byte]]
    sentPackets[] = @[]

    let ct = ConstantRateCoverTraffic.new(
      totalSlots = 2, epochDuration = 1.seconds, enablePrecomputation = true
    )
    ct.setCoverPacketBuilder(mockBuildCoverPacket())
    ct.setCoverPacketSender(mockSendCoverPacket(sentPackets))
    ct.setProofTokenValidator(
      proc(token: seq[byte]): bool {.gcsafe, raises: [].} =
        false # All proofs are stale
    )
    ct.onEpochChange(1)

    let (pid, ma) = makePeerInfo()
    ct.slotPool.addPacket(
      CoverPacket(
        packet: @[0xAA.byte],
        firstHopPeerId: pid,
        firstHopAddr: ma,
        proofToken: @[0x01.byte],
      )
    )

    waitFor ct.emitCoverPacket()
    # Stale proof: should rebuild on-demand but consume only 1 slot
    check ct.slotPool.coverClaimed == 1
    check sentPackets[].len == 1
    # The sent packet should be on-demand (PacketSize), not the prebuilt one
    check sentPackets[][0].len == PacketSize

    # Second emission should still succeed (1 of 2 slots used)
    waitFor ct.emitCoverPacket()
    check ct.slotPool.coverClaimed == 2
    check sentPackets[].len == 2

  test "a pre-built packet is rebuilt only once its records are too old":
    let sentPackets = new seq[seq[byte]]
    sentPackets[] = @[]
    let reclaimed = new seq[seq[byte]]
    reclaimed[] = @[]

    let ct = ConstantRateCoverTraffic.new(
      totalSlots = 2, epochDuration = 1.seconds, enablePrecomputation = true
    )
    ct.setCoverPacketBuilder(mockBuildCoverPacket())
    ct.setCoverPacketSender(mockSendCoverPacket(sentPackets))
    ct.setProofTokenReclaimer(mockReclaimProofToken(reclaimed))
    ct.onEpochChange(1)

    let (pid, ma) = makePeerInfo()
    let now = Moment.now()
    for (staleAt, packet) in [
      (now - 1.seconds, 0xAA.byte), (now + chronos.hours(1), 0xBB.byte)
    ]:
      ct.slotPool.addPacket(
        CoverPacket(
          packet: @[packet],
          firstHopPeerId: pid,
          firstHopAddr: ma,
          proofToken: @[packet],
          recordsStaleAt: Opt.some(staleAt),
        )
      )

    waitFor ct.emitCoverPacket()
    waitFor ct.emitCoverPacket()
    check:
      sentPackets[].len == 2
      sentPackets[][0].len == PacketSize # rebuilt on demand
      sentPackets[][1] == @[0xBB.byte]
      reclaimed[] == @[@[0xAA.byte]]
      ct.slotPool.coverClaimed == 2

suite "CoverTraffic DoS Protection Independence":
  test "SpamProtection epoch change propagates to cover traffic":
    let sp = SpamProtection(proofSize: 0)
    let ct = ConstantRateCoverTraffic.new(totalSlots = 5)
    ct.setCoverPacketBuilder(mockBuildCoverPacket())
    ct.setCoverPacketSender(mockSendCoverPacket(new seq[seq[byte]]))

    sp.registerOnEpochChange(
      proc(epoch: uint64) {.gcsafe, raises: [].} =
        ct.onEpochChange(epoch)
    )

    for _ in 0 ..< 5:
      discard ct.slotPool.claimSlot()
    check ct.slotPool.availableSlots == 0

    sp.notifyEpochChange(10)
    check:
      ct.slotPool.epoch == 10
      ct.slotPool.availableSlots == 5

type PendingCover = object
  ## Cover traffic whose emission stays pending, before its send or in it, until
  ## the test cancels it. `started` fires when the emission starts to wait.
  ct: ConstantRateCoverTraffic
  started: AsyncEvent
  reclaimed: ref seq[seq[byte]]
  sent: ref seq[seq[byte]]

proc pendingBeforeSend(
    precomputation = false,
    builder = mockBuildCoverPacket(),
    generator: GenerateAndAppendCoverProofProc = nil,
    hold = Delay(60_000),
    staleProof = false,
    reclaimer = true,
): PendingCover =
  ## The emission waits before its send.
  let
    started = newAsyncEvent()
    reclaimed = new seq[seq[byte]]
    sent = new seq[seq[byte]]
    ct = ConstantRateCoverTraffic.new(
      totalSlots = 10, epochDuration = 1.seconds, enablePrecomputation = precomputation
    )
  ct.setCoverPacketBuilder(builder)
  if not generator.isNil:
    ct.setCoverProofGenerator(generator)
  if staleProof:
    ct.setProofTokenValidator(
      proc(token: seq[byte]): bool {.gcsafe, raises: [].} =
        false
    )
  ct.setCoverPacketSender(mockSendCoverPacket(sent))
  ct.setSendDelaySampler(
    proc(): Delay {.gcsafe, raises: [].} =
      started.fire()
      hold
  )
  if reclaimer:
    ct.setProofTokenReclaimer(
      proc(token: seq[byte]) {.gcsafe, raises: [].} =
        reclaimed[].add(token)
    )
  ct.onEpochChange(1)
  PendingCover(ct: ct, started: started, reclaimed: reclaimed, sent: sent)

proc pendingInSend(precomputation = false, staleProof = false): PendingCover =
  ## The emission goes to its send at once, and the send never finishes.
  let
    started = newAsyncEvent()
    reclaimed = new seq[seq[byte]]
    ct = ConstantRateCoverTraffic.new(
      totalSlots = 10, epochDuration = 1.seconds, enablePrecomputation = precomputation
    )
  ct.setCoverPacketBuilder(mockBuildCoverPacket())
  ct.setCoverPacketSender(
    proc(
        peerId: PeerId, multiAddr: MultiAddress, packet: seq[byte], epoch: uint64
    ): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
      started.fire()
      await newAsyncEvent().wait()
      return ok()
  )
  if staleProof:
    ct.setProofTokenValidator(
      proc(token: seq[byte]): bool {.gcsafe, raises: [].} =
        false
    )
  ct.setProofTokenReclaimer(
    proc(token: seq[byte]) {.gcsafe, raises: [].} =
      reclaimed[].add(token)
  )
  ct.onEpochChange(1)
  PendingCover(ct: ct, started: started, reclaimed: reclaimed, sent: new seq[seq[byte]])

proc coverErrorCount(error: string): float64 =
  try:
    mix_cover_error.value([error])
  except KeyError:
    0.0

proc addPrebuilt(ct: ConstantRateCoverTraffic, proofToken: seq[byte]) =
  let (pid, ma) = makePeerInfo()
  doAssert ct.slotPool.addPacket(
    CoverPacket(
      packet: @[0xAA.byte],
      firstHopPeerId: pid,
      firstHopAddr: ma,
      proofToken: proofToken,
    )
  )

suite "ConstantRateCoverTraffic cancelled emission":
  asyncTest "prebuilt packet cancelled before send returns slot and reclaims token":
    let cover = pendingBeforeSend(precomputation = true)
    cover.ct.addPrebuilt(@[0x7A.byte])

    let emission = cover.ct.emitCoverPacket()
    await cover.started.wait().wait(5.seconds)
    check cover.ct.slotPool.coverClaimed == 1

    await emission.cancelAndWait()
    check:
      cover.reclaimed[] == @[@[0x7A.byte]]
      cover.ct.slotPool.coverClaimed == 0
      cover.sent[].len == 0

  asyncTest "prebuilt packet without token cancelled before send keeps slot":
    ## With spam protection, a packet with no token keeps its slot, because a
    ## proof may have used a message ID.
    let cover = pendingBeforeSend(precomputation = true)
    cover.ct.addPrebuilt(@[])

    let emission = cover.ct.emitCoverPacket()
    await cover.started.wait().wait(5.seconds)

    await emission.cancelAndWait()
    check:
      cover.reclaimed[].len == 0
      cover.ct.slotPool.coverClaimed == 1

  asyncTest "on-demand packet cancelled before send returns slot and reclaims token":
    let cover = pendingBeforeSend()

    let emission = cover.ct.emitCoverPacket()
    await cover.started.wait().wait(5.seconds)
    check cover.ct.slotPool.coverClaimed == 1

    await emission.cancelAndWait()
    check:
      cover.reclaimed[] == @[@[0x42.byte]]
      cover.ct.slotPool.coverClaimed == 0
      cover.sent[].len == 0

  asyncTest "on-demand packet proved at send cancelled before send returns slot and reclaims token":
    let proved = newAsyncEvent()
    let cover = pendingBeforeSend(
      builder = mockBuildCoverPacketNoToken(), generator = mockProofAtSend(proved)
    )

    let emission = cover.ct.emitCoverPacket()
    await proved.wait().wait(5.seconds)
    check cover.ct.slotPool.coverClaimed == 1

    await emission.cancelAndWait()
    check:
      cover.reclaimed[] == @[@[0x55.byte]]
      cover.ct.slotPool.coverClaimed == 0
      cover.sent[].len == 0

  asyncTest "prebuilt packet proved at send cancelled before send returns slot and reclaims token":
    let proved = newAsyncEvent()
    let cover =
      pendingBeforeSend(precomputation = true, generator = mockProofAtSend(proved))
    cover.ct.addPrebuilt(@[])

    let emission = cover.ct.emitCoverPacket()
    await proved.wait().wait(5.seconds)

    await emission.cancelAndWait()
    check:
      cover.reclaimed[] == @[@[0x55.byte]]
      cover.ct.slotPool.coverClaimed == 0
      cover.sent[].len == 0

  asyncTest "packet without spam protection cancelled before send returns slot":
    let cover =
      pendingBeforeSend(builder = mockBuildCoverPacketNoToken(), reclaimer = false)

    let emission = cover.ct.emitCoverPacket()
    await cover.started.wait().wait(5.seconds)
    check cover.ct.slotPool.coverClaimed == 1

    await emission.cancelAndWait()
    check:
      cover.ct.slotPool.coverClaimed == 0
      cover.sent[].len == 0

  asyncTest "packet with build token and no reclaimer cancelled before send keeps slot":
    let cover = pendingBeforeSend(reclaimer = false)

    let emission = cover.ct.emitCoverPacket()
    await cover.started.wait().wait(5.seconds)
    check cover.ct.slotPool.coverClaimed == 1

    await emission.cancelAndWait()
    check cover.ct.slotPool.coverClaimed == 1

  asyncTest "packet proved at send with no reclaimer cancelled before send keeps slot":
    let proved = newAsyncEvent()
    let cover = pendingBeforeSend(
      builder = mockBuildCoverPacketNoToken(),
      generator = mockProofAtSend(proved),
      reclaimer = false,
    )

    let emission = cover.ct.emitCoverPacket()
    await proved.wait().wait(5.seconds)
    check cover.ct.slotPool.coverClaimed == 1

    await emission.cancelAndWait()
    check cover.ct.slotPool.coverClaimed == 1

  asyncTest "packet cancelled during proof at send keeps slot":
    let started = newAsyncEvent()
    let cover = pendingBeforeSend(
      builder = mockBuildCoverPacketNoToken(),
      generator = mockPendingProofAtSend(started),
    )

    let emission = cover.ct.emitCoverPacket()
    await started.wait().wait(5.seconds)

    await emission.cancelAndWait()
    check:
      cover.reclaimed[].len == 0
      cover.ct.slotPool.coverClaimed == 1

  asyncTest "packet proved at send as cancel comes returns slot and reclaims token":
    let (proofStarted, gate) = (newAsyncEvent(), newAsyncEvent())
    let cover = pendingBeforeSend(
      builder = mockBuildCoverPacketNoToken(),
      generator = mockGatedProofAtSend(proofStarted, gate),
    )

    let emission = cover.ct.emitCoverPacket()
    await proofStarted.wait().wait(5.seconds)
    check cover.ct.slotPool.coverClaimed == 1

    gate.fire()
    await emission.cancelAndWait()
    check:
      cover.reclaimed[] == @[@[0x66.byte]]
      cover.ct.slotPool.coverClaimed == 0
      cover.sent[].len == 0

  asyncTest "on-demand packet proved at send held across epoch change reclaims token":
    let proved = newAsyncEvent()
    let cover = pendingBeforeSend(
      builder = mockBuildCoverPacketNoToken(),
      generator = mockProofAtSend(proved),
      hold = Delay(100),
    )

    let emission = cover.ct.emitCoverPacket()
    await proved.wait().wait(5.seconds)
    cover.ct.onEpochChange(2)
    await emission.wait(5.seconds)
    check:
      cover.reclaimed[] == @[@[0x55.byte]]
      cover.sent[].len == 0

  asyncTest "prebuilt packet proved at send held across epoch change reclaims token":
    let proved = newAsyncEvent()
    let cover = pendingBeforeSend(
      precomputation = true, generator = mockProofAtSend(proved), hold = Delay(100)
    )
    cover.ct.addPrebuilt(@[])

    let emission = cover.ct.emitCoverPacket()
    await proved.wait().wait(5.seconds)
    cover.ct.onEpochChange(2)
    await emission.wait(5.seconds)
    check:
      cover.reclaimed[] == @[@[0x55.byte]]
      cover.sent[].len == 0

  asyncTest "stale prebuilt packet reclaims token of its proof at send before rebuild":
    let cover = pendingBeforeSend(
      precomputation = true,
      generator = mockProofAtSend(newAsyncEvent()),
      hold = Delay(0),
      staleProof = true,
    )
    cover.ct.addPrebuilt(@[0x7A.byte])

    await cover.ct.emitCoverPacket().wait(5.seconds)
    check:
      cover.reclaimed[] == @[@[0x7A.byte], @[0x55.byte]]
      cover.sent[].len == 1

  asyncTest "packet cancelled after epoch change reclaims token, returns no slot":
    let cover = pendingBeforeSend()

    let emission = cover.ct.emitCoverPacket()
    await cover.started.wait().wait(5.seconds)

    cover.ct.onEpochChange(2)
    check cover.ct.slotPool.claimSlotForCover()

    await emission.cancelAndWait()
    check:
      cover.reclaimed[] == @[@[0x42.byte]]
      cover.ct.slotPool.coverClaimed == 1

  asyncTest "cancel after build failure returns slot and counts no error":
    let cover = pendingBeforeSend(builder = mockBuildCoverPacketFailing())
    let buildFailed = coverErrorCount("BUILD_FAILED")

    let emission = cover.ct.emitCoverPacket()
    await cover.started.wait().wait(5.seconds)
    check cover.ct.slotPool.coverClaimed == 1

    await emission.cancelAndWait()
    check:
      cover.ct.slotPool.coverClaimed == 0
      coverErrorCount("BUILD_FAILED") == buildFailed

  asyncTest "cancel after build failure and epoch change counts no error":
    let cover = pendingBeforeSend(builder = mockBuildCoverPacketFailing())
    let buildFailed = coverErrorCount("BUILD_FAILED")
    let epochCrossed = coverErrorCount("EPOCH_CROSSED")

    let emission = cover.ct.emitCoverPacket()
    await cover.started.wait().wait(5.seconds)

    cover.ct.onEpochChange(2)
    check cover.ct.slotPool.claimSlotForCover()

    await emission.cancelAndWait()
    check:
      cover.ct.slotPool.coverClaimed == 1
      coverErrorCount("BUILD_FAILED") == buildFailed
      coverErrorCount("EPOCH_CROSSED") == epochCrossed

  asyncTest "on-demand packet cancelled in send keeps slot and token":
    let cover = pendingInSend()

    let emission = cover.ct.emitCoverPacket()
    await cover.started.wait().wait(5.seconds)

    await emission.cancelAndWait()
    check:
      cover.reclaimed[].len == 0
      cover.ct.slotPool.coverClaimed == 1

  asyncTest "prebuilt packet cancelled in send keeps slot and token":
    let cover = pendingInSend(precomputation = true)
    cover.ct.addPrebuilt(@[0x7A.byte])

    let emission = cover.ct.emitCoverPacket()
    await cover.started.wait().wait(5.seconds)

    await emission.cancelAndWait()
    check:
      cover.reclaimed[].len == 0
      cover.ct.slotPool.coverClaimed == 1

  asyncTest "rebuilt packet cancelled in send keeps slot and token":
    let cover = pendingInSend(precomputation = true, staleProof = true)
    cover.ct.addPrebuilt(@[0x7A.byte])

    let emission = cover.ct.emitCoverPacket()
    await cover.started.wait().wait(5.seconds)
    # The cover traffic reclaimed the stale token before the new build.
    check cover.reclaimed[] == @[@[0x7A.byte]]

    await emission.cancelAndWait()
    check:
      cover.reclaimed[] == @[@[0x7A.byte]]
      cover.ct.slotPool.coverClaimed == 1
