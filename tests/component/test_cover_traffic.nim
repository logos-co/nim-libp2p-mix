# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, results
import libp2p/[protocodec, peerid, multiaddress, switch, builders]
import libp2p_mix
import libp2p_mix/mix_protocol
import libp2p_mix/cover_traffic
import libp2p_mix/delay_strategy
import libp2p_mix/serialization
import libp2p_mix/mix_node
import libp2p_mix/spam_protection

import metrics
import libp2p_mix/mix_metrics
import ../tools/[lifecycle, unittest, crypto]
import ../[utils, spam_protection_impl]

type StuckCover = ref object of CoverTraffic
  ## Cover traffic whose stop waits on `gate`, as one does on a proof that
  ## ignores cancellation.
  gate: Future[void]

method start(ct: StuckCover) {.async: (raises: [CancelledError]).} =
  discard

method stop(ct: StuckCover) {.async: (raises: []).} =
  try:
    await ct.gate
  except CatchableError:
    discard

suite "Cover Traffic - Integration":
  asyncTeardown:
    checkTrackers()

  asyncTest "buildCoverPacket produces valid Sphinx that can be processed by each hop":
    let nodes = await setupMixNodes(5)
    startAndDeferStop(nodes)

    let node = nodes[0]
    let buildRes = await node.buildCoverPacket()
    check buildRes.isOk
    let built = buildRes.get()

    check built.packet.len == PacketSize
    check built.firstHopPeerId != node.switch.peerId

    # Verify the packet can be deserialized as a valid Sphinx packet
    let sphinxPacket = SphinxPacket.deserialize(built.packet)
    check sphinxPacket.isOk

  asyncTest "cover packet traverses network and is silently discarded at exit":
    let nodes = await setupMixNodes(
      5, delayStrategy = Opt.some(DelayStrategy(FixedDelayStrategy(delay: 0)))
    )
    startAndDeferStop(nodes)

    let ct = ConstantRateCoverTraffic.new(
      totalSlots = 10, epochDuration = 100.seconds, useInternalEpochTimer = false
    )

    ct.setCoverPacketBuilder(
      proc(
          epoch: uint64
      ): Future[Result[CoverPacketBuild, string]] {.async: (raises: [CancelledError]).} =
        return await nodes[0].buildCoverPacket(epoch)
    )
    ct.setCoverPacketSender(
      proc(
          peerId: PeerId, multiAddr: MultiAddress, packet: seq[byte], epoch: uint64
      ): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
        return
          await nodes[0].sendCoverPacket(peerId, multiAddr, packet, Opt.some(epoch))
    )
    ct.onEpochChange(1)

    let coverReceivedBefore = mix_cover_received.value()

    await ct.emitCoverPacket()
    check ct.slotPool.coverClaimed == 1

    # Verify cover packet was received at exit and silently discarded
    checkUntilTimeout:
      mix_cover_received.value() > coverReceivedBefore

  asyncTest "slot exhaustion blocks local send, epoch reset unblocks":
    let nodes = await setupMixNodes(5)
    let (destNode, _) = await setupDestNode(NoReplyProtocol.new())
    await startNodes(nodes)
    defer:
      await stopNodes(nodes)
      await stopDestNode(destNode)

    let ct = ConstantRateCoverTraffic.new(totalSlots = 2, useInternalEpochTimer = false)
    ct.onEpochChange(1)
    nodes[0].coverTraffic = Opt.some(CoverTraffic(ct))

    let incoming = newAsyncQueue[seq[byte]]()

    # First send succeeds (claims 1 of 2 slots)
    let res1 = await nodes[0].anonymizeLocalProtocolSend(
      incoming, @[1.byte], ProtoCodec("/test/1.0.0"), destNode.toMixDestination(), 0
    )
    check res1.isOk

    # Second send succeeds (claims 2 of 2 slots)
    let res2 = await nodes[0].anonymizeLocalProtocolSend(
      incoming, @[2.byte], ProtoCodec("/test/1.0.0"), destNode.toMixDestination(), 0
    )
    check res2.isOk

    # Third send fails — slots exhausted
    let res3 = await nodes[0].anonymizeLocalProtocolSend(
      incoming, @[3.byte], ProtoCodec("/test/1.0.0"), destNode.toMixDestination(), 0
    )
    check res3.isErr
    check res3.error == "No slots available in current epoch"

    # Epoch reset unblocks
    ct.onEpochChange(2)
    let res4 = await nodes[0].anonymizeLocalProtocolSend(
      incoming, @[4.byte], ProtoCodec("/test/1.0.0"), destNode.toMixDestination(), 0
    )
    check res4.isOk

  asyncTest "a send that fails validation does not consume a slot":
    ## The slot pool has no refund path, so the claim happens only once the
    ## packet is about to be sent. A send rejected before that must leave the
    ## pool untouched, otherwise repeated failures exhaust the epoch budget.
    let nodes = await setupMixNodes(2)
    let (destNode, _) = await setupDestNode(NoReplyProtocol.new())
    await startNodes(nodes)
    defer:
      await stopNodes(nodes)
      await stopDestNode(destNode)

    let ct = ConstantRateCoverTraffic.new(totalSlots = 4, useInternalEpochTimer = false)
    ct.onEpochChange(1)
    nodes[0].coverTraffic = Opt.some(CoverTraffic(ct))

    let incoming = newAsyncQueue[seq[byte]]()
    let before = ct.slotPool.availableSlots

    # Only 2 nodes exist, so the pool cannot satisfy PathLength.
    for _ in 0 ..< 3:
      let res = await nodes[0].anonymizeLocalProtocolSend(
        incoming, @[1.byte], ProtoCodec("/test/1.0.0"), destNode.toMixDestination(), 0
      )
      check res.isErr

    check ct.slotPool.availableSlots == before

  asyncTest "MixProtocol wires SpamProtection epoch changes to cover traffic":
    let nodeInfos = MixNodeInfo.generateRandomMany(5, rng())
    let mixNodeInfo = nodeInfos[0]
    let switch =
      createSwitch(mixNodeInfo.multiAddr, Opt.some(mixNodeInfo.libp2pPrivKey))

    let sp = newRateLimitSpamProtection(100)
    let ct = ConstantRateCoverTraffic.new(totalSlots = 5)

    discard MixProtocol.new(
      mixNodeInfo,
      switch,
      spamProtection = Opt.some(SpamProtection(sp)),
      delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
      coverTraffic = Opt.some(CoverTraffic(ct)),
    )

    # Exhaust slots
    for _ in 0 ..< 5:
      discard ct.slotPool.claimSlot()
    check ct.slotPool.availableSlots == 0

    # SpamProtection epoch change should propagate to cover traffic
    sp.notifyEpochChange(42)
    check ct.slotPool.epoch == 42
    check ct.slotPool.availableSlots == 5

  proc ready(rateLimit: uint64): MixMembership =
    MixMembership(state: MixMembershipState.Ready, rateLimit: rateLimit)

  proc coverNode(
      membership = MixMembership(state: MixMembershipState.Awaiting), conf = CoverConf()
  ): (MixProtocol, RateLimitSpamProtection) =
    let mixNodeInfo = MixNodeInfo.generateRandomMany(1, rng())[0]
    let switch =
      createSwitch(mixNodeInfo.multiAddr, Opt.some(mixNodeInfo.libp2pPrivKey))
    let sp = newRateLimitSpamProtection(100)
    sp.epochDuration = 60.seconds
    sp.setMembership(membership)
    let node = MixProtocol.new(
      mixNodeInfo,
      switch,
      spamProtection = Opt.some(SpamProtection(sp)),
      delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
      coverConf = Opt.some(conf),
    )
    (node, sp)

  proc slots(node: MixProtocol): int =
    node.coverTraffic.get().slotPool.totalSlots

  asyncTest "spam protection that reports no membership runs no cover":
    let (node, sp) = coverNode(MixMembership())
    check:
      sp.membership().state == MixMembershipState.Awaiting
      node.coverTraffic.isNone()

  test "a ready membership without a rate limit is refused":
    let sp = newRateLimitSpamProtection(100)
    expect AssertionDefect:
      sp.setMembership(MixMembership(state: MixMembershipState.Ready))
    check sp.membership().state == MixMembershipState.Awaiting

  test "a cover config needs spam protection that has an epoch length":
    proc newNode(sp: Opt[SpamProtection]) =
      let mixNodeInfo = MixNodeInfo.generateRandomMany(1, rng())[0]
      let switch =
        createSwitch(mixNodeInfo.multiAddr, Opt.some(mixNodeInfo.libp2pPrivKey))
      discard MixProtocol.new(
        mixNodeInfo, switch, spamProtection = sp, coverConf = Opt.some(CoverConf())
      )

    expect AssertionDefect:
      newNode(Opt.none(SpamProtection))
    expect AssertionDefect:
      newNode(Opt.some(SpamProtection(newRateLimitSpamProtection(100))))

  test "a cover config forwards precomputation settings and refuses negative batch size":
    let (defaultNode, _) = coverNode(ready(20))
    let defaultCt = ConstantRateCoverTraffic(defaultNode.coverTraffic.get())
    check defaultCt.enablePrecomputation

    let (onDemandNode, _) = coverNode(ready(20), CoverConf(enablePrecomputation: false))
    let onDemandCt = ConstantRateCoverTraffic(onDemandNode.coverTraffic.get())
    check not onDemandCt.enablePrecomputation

    let (precomputeNode, _) = coverNode(
      ready(20), CoverConf(enablePrecomputation: true, precomputeBatchSize: 5)
    )
    let precomputeCt = ConstantRateCoverTraffic(precomputeNode.coverTraffic.get())
    check:
      precomputeCt.enablePrecomputation
      precomputeCt.precomputeBatchSize == 5

    expect AssertionDefect:
      discard coverNode(ready(20), CoverConf(precomputeBatchSize: -1))

  asyncTest "cover waits for a ready membership and takes R from its rate limit":
    let (node, sp) = coverNode()
    check node.coverTraffic.isNone()

    sp.setMembership(ready(20))
    check:
      node.slots() == 20
      not node.coverTrafficPending()

    sp.notifyEpochChange(7)
    check node.coverTraffic.get().slotPool.epoch == 7

  asyncTest "a membership ready mid-epoch starts cover at the next epoch boundary":
    let (node, sp) = coverNode()
    sp.notifyEpochChange(1)
    sp.setMembership(ready(20))
    check:
      node.coverTraffic.isNone()
      node.coverTrafficPending()

    # The same epoch again is no boundary.
    sp.notifyEpochChange(1)
    check node.coverTraffic.isNone()

    sp.notifyEpochChange(2)
    check:
      node.slots() == 20
      not node.coverTrafficPending()
      node.coverTraffic.get().slotPool.epoch == 2

  asyncTest "a new rate limit replaces cover at the boundary, the running one keeps its pool until then":
    let (node, sp) = coverNode(ready(20))
    sp.notifyEpochChange(1)
    let first = node.coverTraffic.get()

    sp.setMembership(ready(50))
    check:
      node.coverTraffic.get() == first
      first.slotPool.claimSlot().success

    sp.notifyEpochChange(2)
    check:
      node.slots() == 50
      node.coverTraffic.get().slotPool.epoch == 2

    sp.notifyEpochChange(3)
    check first.slotPool.epoch == 1

  asyncTest "a membership no longer usable stops cover, also cover waiting for the boundary":
    let (node, sp) = coverNode(ready(20))
    sp.notifyEpochChange(1)
    sp.setMembership(ready(50))
    check node.coverTrafficPending()

    sp.setMembership(MixMembership(state: MixMembershipState.Unusable))
    check:
      node.coverTraffic.isNone()
      not node.coverTrafficPending()

    sp.notifyEpochChange(2)
    check node.coverTraffic.isNone()

  asyncTest "an epoch announced again, or an earlier one, does not refill the slot pool":
    let (node, sp) = coverNode(ready(3))
    sp.notifyEpochChange(5)
    let pool = node.coverTraffic.get().slotPool
    for _ in 0 ..< 3:
      check pool.claimSlot().success

    sp.notifyEpochChange(5)
    sp.notifyEpochChange(4)
    check:
      pool.epoch == 5
      pool.availableSlots == 0

    sp.notifyEpochChange(6)
    check pool.availableSlots == 3

  asyncTest "cover a callback swaps in while the node stops is not left running":
    let (node, sp) = coverNode(ready(20))
    await node.start()
    sp.notifyEpochChange(1)
    sp.setMembership(ready(50))
    check node.coverTrafficPending()

    let stopping = node.stop()
    # The boundary arrives while the node stops.
    sp.notifyEpochChange(2)
    await stopping
    let next = ConstantRateCoverTraffic(node.coverTraffic.get())
    check:
      next.slotPool.totalSlots == 50
      not next.isRunning()

  asyncTest "a host callback sees the membership after cover followed it":
    let (node, sp) = coverNode()
    var seen: seq[(MixMembershipState, bool)]
    sp.registerOnMembershipChange(
      proc(m: MixMembership) {.gcsafe, raises: [].} =
        seen.add((m.state, node.coverTraffic.isSome()))
    )
    sp.setMembership(ready(20))
    sp.setMembership(ready(20))
    sp.setMembership(MixMembership(state: MixMembershipState.Unusable))
    check seen ==
      @[(MixMembershipState.Ready, true), (MixMembershipState.Unusable, false)]

  asyncTest "a cover stop that does not end holds the node stop for a bounded time only":
    let mixNodeInfo = MixNodeInfo.generateRandomMany(1, rng())[0]
    let switch =
      createSwitch(mixNodeInfo.multiAddr, Opt.some(mixNodeInfo.libp2pPrivKey))
    let ct = StuckCover(slotPool: SlotPool.new(5), gate: newFuture[void]())
    let node = MixProtocol.new(
      mixNodeInfo,
      switch,
      delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
      coverTraffic = Opt.some(CoverTraffic(ct)),
    )

    let started = Moment.now()
    await node.stop()
    let waited = Moment.now() - started
    check:
      waited >= 4.seconds
      waited < 8.seconds
    ct.gate.complete()

  asyncTest "cover from a cover config emits on running nodes":
    # Interval (1 + L) * P / floor(f * R) = 4 * 1 s / 10 = 400 ms.
    let nodes = await setupMixNodes(
      5,
      spamProtectionRateLimit = Opt.some(10),
      delayStrategy = Opt.some(DelayStrategy(FixedDelayStrategy(delay: 0))),
      coverConf = Opt.some(CoverConf(rateFraction: 1.0)),
    )
    let receivedBefore = mix_cover_received.value()
    startAndDeferStop(nodes)

    checkUntilTimeout:
      mix_cover_received.value() > receivedBefore

  asyncTest "cover from a cover config precomputes and emits when enabled":
    let nodes = await setupMixNodes(
      5,
      spamProtectionRateLimit = Opt.some(10),
      delayStrategy = Opt.some(DelayStrategy(FixedDelayStrategy(delay: 0))),
      coverConf = Opt.some(
        CoverConf(rateFraction: 1.0, enablePrecomputation: true, precomputeBatchSize: 2)
      ),
    )
    let precomputedBefore = mix_cover_precomputed.value()
    let receivedBefore = mix_cover_received.value()
    startAndDeferStop(nodes)

    checkUntilTimeout:
      mix_cover_precomputed.value() > precomputedBefore and
        mix_cover_received.value() > receivedBefore

  asyncTest "no cover traffic configured — send works without slot claiming":
    let nodes = await setupMixNodes(5)
    startAndDeferStop(nodes)

    check nodes[0].coverTraffic.isNone

    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)

    let incoming = newAsyncQueue[seq[byte]]()
    let sendRes = await nodes[0].anonymizeLocalProtocolSend(
      incoming,
      @[1.byte, 2, 3],
      ProtoCodec("/test/1.0.0"),
      destNode.toMixDestination(),
      0,
    )
    check sendRes.isOk

    let receivedMsg = await nrProto.receivedMessages.get().wait(2.seconds)
    check receivedMsg.data.len > 0
