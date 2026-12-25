# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, sequtils, strutils]
import chronos, results, metrics
import libp2p/[peerid, multiaddress, switch, builders]
import libp2p_mix
import libp2p_mix/mix_protocol
import libp2p_mix/cover_traffic {.all.}
import libp2p_mix/delay_strategy
import libp2p_mix/serialization
import libp2p_mix/mix_node
import libp2p_mix/spam_protection
import libp2p_mix/sphinx
from libp2p_mix/padding import DataSize
import libp2p_mix/[exit_layer, mix_metrics, surb_store, tag_manager]

import ../tools/[lifecycle, unittest, crypto]
import ../[utils, spam_protection_impl]

privateAccess(MixProtocol)
privateAccess(PoissonRateCoverTraffic)
privateAccess(SlotPool)
privateAccess(SpamProtection)
privateAccess(typeof(default(MixProtocol).cover))
privateAccess(ExitLayer)
privateAccess(SurbStore)
privateAccess(TagManager)

proc newSpamCoverNode(sp: SpamProtection, ct: PoissonRateCoverTraffic): MixProtocol =
  ## A node with `sp` and `ct`, wired through `MixProtocol.new` and not started.
  let info = MixNodeInfo.generateRandom(0, rng())
  MixProtocol.new(
    info,
    createSwitch(info.multiAddr, Opt.some(info.libp2pPrivKey)),
    spamProtection = Opt.some(sp),
    delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
    coverTraffic = Opt.some(CoverTraffic(ct)),
  )

proc echoThrough(
    sender, destination: MixProtocol, codec: string, payload: seq[byte]
): Future[seq[byte]] {.async.} =
  ## Sends `payload` from `sender` to the `codec` echo service on
  ## `destination`, and returns the reply that comes back through the SURB.
  let conn = sender
    .toConnection(
      destination.toMixDestination(),
      codec,
      MixParameters(expectReply: Opt.some(true), numSurbs: Opt.some(byte(1))),
    )
    .expect("could not build connection")
  defer:
    await conn.close()
  await conn.writeLp(payload).wait(30.seconds)
  return await conn.readLp(EchoMaxReadLen).wait(30.seconds)

proc sendFromLast(nodes: seq[MixProtocol]): Future[Result[Opt[SurbSession], string]] =
  ## A send without SURBs from the last node to the first.
  nodes[^1].anonymizeLocalProtocolSend(
    newAsyncQueue[seq[byte]](), @[1.byte], "/test/1.0.0", nodes[0].toMixDestination(), 0
  )

type LoopCountingClock = ref object of PoissonRateCoverTraffic
  ## Counts the loop packets that return to this node.
  loopReturns: int

method onCoverReceived(ct: LoopCountingClock) {.gcsafe, raises: [].} =
  ct.loopReturns += 1

func loopsReturnedSince(
    clocks: openArray[LoopCountingClock], before: openArray[int]
): bool =
  ## Whether every clock's loop returns rose above its count in `before`.
  for i, ct in clocks:
    if ct.loopReturns <= before[i]:
      return false
  true

type CountingDelayStrategy = ref object of DelayStrategy
  ## Counts the delays drawn for packets the nodes build: one for each hop of a
  ## path but the last.
  sampling: NoSamplingDelayStrategy
  entries: int

method generateForEntry(self: CountingDelayStrategy): Delay {.gcsafe, raises: [].} =
  inc self.entries
  self.sampling.generateForEntry()

method generateForIntermediate(
    self: CountingDelayStrategy, encodedDelay: Delay
): Delay {.gcsafe, raises: [].} =
  self.sampling.generateForIntermediate(encodedDelay)

proc newCountingDelayStrategy(): CountingDelayStrategy =
  CountingDelayStrategy(sampling: NoSamplingDelayStrategy.new(rng()))

suite "Cover Traffic - Integration":
  asyncTeardown:
    checkTrackers()

  asyncTest "buildLoopPacket produces a Sphinx packet without its proof":
    let delays = newCountingDelayStrategy()
    let nodes = await setupMixNodes(5, delayStrategy = Opt.some(DelayStrategy(delays)))
    startAndDeferStop(nodes)

    let node = nodes[0]
    let built = (await node.buildLoopPacket()).expect("loop packet")
    check:
      built.packet.len == PacketSize
      built.firstHopPeerId != node.switch.peerInfo.peerId
      SphinxPacket.deserialize(built.packet).isOk
      # One delay for each of the `PathLength` hops but the last, this node.
      delays.entries == PathLength - 1

  asyncTest "an idle tick sends a loop that returns to its origin and counts no exit receipt":
    let ct = LoopCountingClock.newManualClock(totalSlots = 4 * PathLength, epoch = 1)
    let nodes = await setupMixNodes(5, cover = Opt.some(CoverTraffic(ct)))
    startAndDeferStop(nodes)
    let exitsBefore = receivedCount("Exit")

    await ct.serveTick()
    check ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare - 1
    checkUntilTimeout:
      ct.loopReturns == 1
    # A node with cover traffic exports no exit counts, so the exported counters
    # do not count loop returns (Mix Cover Traffic spec §9.2).
    check receivedCount("Exit") == exitsBefore

  asyncTest "a node with cover traffic refuses a send outside its ticks":
    let ct = newManualClock(totalSlots = 4 * PathLength, epoch = 1)
    let nodes = await setupMixNodes(5, cover = Opt.some(CoverTraffic(ct)))
    startAndDeferStop(nodes)

    let loop = (await nodes[0].buildLoopPacket()).expect("loop packet")
    let res = await nodes[0].sendCoverPacket(
      loop.firstHopPeerId, loop.firstHopAddr, loop.packet
    )
    check:
      res.isErr
      res.error == "sendCoverPacket: cover traffic sends every origination on a tick"
      ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare

  asyncTest "a local send waits for a tick and takes it in place of a loop":
    let ct = newManualClock(totalSlots = 4 * PathLength, epoch = 1)
    let nodes = await setupMixNodes(5, cover = Opt.some(CoverTraffic(ct)))
    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    startAndDeferStop(nodes)
    defer:
      await stopDestNode(destNode)

    let sending = nodes[0].anonymizeLocalProtocolSend(
      newAsyncQueue[seq[byte]](),
      @[1.byte, 2, 3],
      "/test/1.0.0",
      destNode.toMixDestination(),
      0,
    )
    checkUntilTimeout:
      ct.queue.len == 1
    check ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare

    await ct.serveTick()
    check (await sending.wait(2.seconds)).isOk
    let received = await nrProto.receivedMessages.get().wait(2.seconds)
    check received.data.len > 0

  asyncTest "a tick's proof runs between the builds of sends started together":
    # Mix Cover Traffic spec §9.1.
    let ct = newManualClock(epoch = 1)
    let delays = newCountingDelayStrategy()
    let nodes = await setupMixNodes(
      5,
      delayStrategy = Opt.some(DelayStrategy(delays)),
      cover = Opt.some(CoverTraffic(ct)),
    )
    startAndDeferStop(nodes)
    let releaseProof = newAsyncEvent()
    let drawsAtProof = new int
    let proved = new bool
    ct.setProofGenerator(
      proc(
          packet: seq[byte], epoch: uint64
      ): Future[Result[seq[byte], string]] {.async: (raises: [CancelledError]).} =
        await releaseProof.wait()
        drawsAtProof[] = delays.entries
        proved[] = true
        return ok(packet)
    )

    # An idle tick, whose loop's proof waits.
    let tick = ct.serveTick()
    let loopDraws = delays.entries
    let sends = (0 ..< 3).mapIt(nodes.sendToLast())
    # The proof becomes ready while the first send holds the build gate.
    releaseProof.fire()
    checkUntilTimeout:
      proved[]
    # A send without SURBs draws PathLength - 1 delays, so the proof resumed
    # after exactly one send build.
    check drawsAtProof[] == loopDraws + PathLength - 1

    await tick.wait(2.seconds)
    checkUntilTimeout:
      ct.queue.len == 3
    for sending in sends:
      await sending.cancelAndWait()

  asyncTest "a held build gate stops send and reply builds until it is released":
    # Mix Cover Traffic spec §9.1.
    let ct = newManualClock(epoch = 1)
    let nodes = await setupMixNodes(5, cover = Opt.some(CoverTraffic(ct)), coverAt = 4)
    startAndDeferStop(nodes)
    let releaseGate = newAsyncEvent()
    let holding = ct.holdBuildGate(releaseGate)

    let sending = nodes.sendFromLast()
    let replying = nodes[4].sendSurbReply(nodes.replySurb(), @[2.byte])
    # Nothing marks a build that does not happen, so give them a few turns.
    await sleepAsync(50.milliseconds)
    check:
      ct.queue.len == 0
      not replying.finished

    releaseGate.fire()
    await holding.wait(2.seconds)
    checkUntilTimeout:
      ct.queue.len == 1
    check (await replying.wait(2.seconds)).isOk
    await sending.cancelAndWait()

  asyncTest "a reply cancelled while it waits for the build gate returns its slot":
    let ct = newManualClock(epoch = 1)
    let nodes = await setupMixNodes(5, cover = Opt.some(CoverTraffic(ct)), coverAt = 4)
    startAndDeferStop(nodes)
    let releaseGate = newAsyncEvent()
    let holding = ct.holdBuildGate(releaseGate)

    let replying = nodes[4].sendSurbReply(nodes.replySurb(), @[2.byte])
    check ct.slotPool.availableSlots(Forward) == ct.slotPool.forwardingShare - 1
    await replying.cancelAndWait()
    check ct.slotPool.availableSlots(Forward) == ct.slotPool.forwardingShare
    releaseGate.fire()
    await holding.wait(2.seconds)

  asyncTest "a reply too large to build claims no slot":
    let ct = newManualClock(epoch = 1)
    let nodes = await setupMixNodes(5, cover = Opt.some(CoverTraffic(ct)), coverAt = 4)
    startAndDeferStop(nodes)

    check:
      (await nodes[4].sendSurbReply(nodes.replySurb(), newSeq[byte](DataSize + 1))).isErr
      ct.slotPool.availableSlots(Forward) == ct.slotPool.forwardingShare

  asyncTest "a reply is sent with the queue full and no tick, on a forwarding slot":
    let ct = newManualClock(queueLimit = 1, epoch = 1)
    let nodes = await setupMixNodes(5, cover = Opt.some(CoverTraffic(ct)), coverAt = 4)
    startAndDeferStop(nodes)
    let sending = nodes.sendFromLast()
    checkUntilTimeout:
      ct.queue.len == 1

    check:
      (await nodes[4].sendSurbReply(nodes.replySurb(), @[2.byte]).wait(2.seconds)).isOk
      ct.queue.len == 1
      ct.slotPool.availableSlots(Forward) == ct.slotPool.forwardingShare - 1
      ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare
    await sending.cancelAndWait()

  asyncTest "a reply that finds no forwarding slot is rejected and changes no metric":
    let ct = newManualClock(epoch = 1)
    let nodes = await setupMixNodes(5, cover = Opt.some(CoverTraffic(ct)), coverAt = 4)
    startAndDeferStop(nodes)
    let surb = nodes.replySurb()
    while ct.slotPool.claimSlot(Forward).isSome:
      discard

    let metricsBefore = mixMetrics()
    let res = await nodes[4].sendSurbReply(surb, @[2.byte]).wait(2.seconds)
    check:
      res.isErr
      res.error == "could not send reply: no forwarding slot is left in this epoch"
      mixMetrics() == metricsBefore

  asyncTest "a send cancelled while it waits for the build gate leaves the gate usable":
    let ct = newManualClock(epoch = 1)
    let nodes = await setupMixNodes(5, cover = Opt.some(CoverTraffic(ct)))
    startAndDeferStop(nodes)
    let releaseGate = newAsyncEvent()
    let holding = ct.holdBuildGate(releaseGate)

    await nodes.sendToLast().cancelAndWait()
    releaseGate.fire()
    await holding.wait(2.seconds)
    let later = nodes.sendToLast()
    checkUntilTimeout:
      ct.queue.len == 1
    await later.cancelAndWait()

  asyncTest "a send that finds the queue full after the build gate builds no packet":
    let ct = newManualClock(queueLimit = 1, epoch = 1)
    let delays = newCountingDelayStrategy()
    let nodes = await setupMixNodes(
      5,
      delayStrategy = Opt.some(DelayStrategy(delays)),
      cover = Opt.some(CoverTraffic(ct)),
      coverAt = 4,
    )
    startAndDeferStop(nodes)
    let releaseGate = newAsyncEvent()
    let holding = ct.holdBuildGate(releaseGate)

    # Both sends wait at the gate while the queue is empty.
    let queued = nodes.sendFromLast()
    let rejected = nodes.sendFromLast()
    releaseGate.fire()
    await holding.wait(2.seconds)
    let res = await rejected.wait(2.seconds)
    check:
      res.isErr
      res.error == "Origination queue is full"
      ct.queue.len == 1
      # The delays of the queued send alone.
      delays.entries == PathLength - 1
    await queued.cancelAndWait()

  asyncTest "a loop build that fails on a cover node is not counted":
    # Two nodes cannot make a loop path, so every loop build fails.
    let ct = newManualClock(totalSlots = 4 * PathLength, epoch = 1)
    let nodes = await setupMixNodes(2, cover = Opt.some(CoverTraffic(ct)))
    startAndDeferStop(nodes)
    let lowPoolBefore = errorCount("Cover", "LOW_MIX_POOL")

    await ct.serveTick()
    # The count of failed builds would follow the count of loop ticks (Mix
    # Cover Traffic spec §9.2).
    check:
      errorCount("Cover", "LOW_MIX_POOL") == lowPoolBefore
      ct.silentTicks == 0
      ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare - 1

  asyncTest "a tick skips the sender's pre-send delay":
    let ct = newManualClock(totalSlots = 4 * PathLength, epoch = 1)
    # Without cover traffic, the sender would hold each send for one minute.
    let nodes = await setupMixNodes(
      5,
      delayStrategy = Opt.some(DelayStrategy(FixedDelayStrategy(delay: Delay(60_000)))),
      cover = Opt.some(CoverTraffic(ct)),
    )
    let (destNode, _) = await setupDestNode(NoReplyProtocol.new())
    startAndDeferStop(nodes)
    defer:
      await stopDestNode(destNode)

    let sending = nodes[0].anonymizeLocalProtocolSend(
      newAsyncQueue[seq[byte]](),
      @[1.byte],
      "/test/1.0.0",
      destNode.toMixDestination(),
      0,
    )
    checkUntilTimeout:
      ct.queue.len == 1
    await ct.serveTick()
    check (await sending.wait(2.seconds)).isOk

  asyncTest "a send past the origination share waits for the next epoch":
    let ct = newManualClock(totalSlots = PathLength, epoch = 1) # origination share of 1
    let nodes = await setupMixNodes(5, cover = Opt.some(CoverTraffic(ct)))
    let (destNode, _) = await setupDestNode(NoReplyProtocol.new())
    startAndDeferStop(nodes)
    defer:
      await stopDestNode(destNode)

    await ct.serveTick()
    let sending = nodes[0].anonymizeLocalProtocolSend(
      newAsyncQueue[seq[byte]](),
      @[1.byte],
      "/test/1.0.0",
      destNode.toMixDestination(),
      0,
    )
    checkUntilTimeout:
      ct.queue.len == 1

    await ct.serveTick()
    check:
      not sending.finished
      ct.silentTicks == 1

    ct.onEpochChange(2)
    await ct.serveTick()
    check (await sending.wait(2.seconds)).isOk

  asyncTest "a send that fails validation queues nothing, spends no slot and is not counted":
    let ct = newManualClock(totalSlots = 4 * PathLength, epoch = 1)
    # Two nodes cannot make a path of PathLength.
    let nodes = await setupMixNodes(2, cover = Opt.some(CoverTraffic(ct)))
    let (destNode, _) = await setupDestNode(NoReplyProtocol.new())
    startAndDeferStop(nodes)
    defer:
      await stopDestNode(destNode)
    let lowPool = errorCount("Entry", "LOW_MIX_POOL")

    let res = await nodes[0].anonymizeLocalProtocolSend(
      newAsyncQueue[seq[byte]](),
      @[1.byte],
      "/test/1.0.0",
      destNode.toMixDestination(),
      0,
    )
    # Each failed send would count a real send (Mix Cover Traffic spec §9.2).
    check:
      res.isErr
      res.error.startsWith("Not enough mix nodes for a send")
      ct.queue.len == 0
      ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare
      errorCount("Entry", "LOW_MIX_POOL") == lowPool

  asyncTest "a node with cover traffic hides its exit layer's counts":
    let nodes = await setupMixNodes(1, cover = Opt.some(CoverTraffic(newManualClock())))
    let plainNodes = await setupMixNodes(1)
    # Address bytes that decode to no peer.
    let undecodable = Hop.init(newSeqWith(AddrSize, 0xFF'u8))

    let invalidBefore = errorCount("Exit", "INVALID_DEST")
    await nodes[0].exitLayer.onMessage("/test/1.0.0", @[1.byte], undecodable, @[])
    check errorCount("Exit", "INVALID_DEST") == invalidBefore

    # Without cover traffic the same call is counted.
    await plainNodes[0].exitLayer.onMessage("/test/1.0.0", @[1.byte], undecodable, @[])
    check errorCount("Exit", "INVALID_DEST") == invalidBefore + 1

  asyncTest "only a node with cover traffic hides its replay tag counts":
    let nodes = await setupMixNodes(2, cover = Opt.some(CoverTraffic(newManualClock())))
    check:
      nodes[0].tagManager.countsHidden
      not nodes[1].tagManager.countsHidden

  asyncTest "live clocks on every node carry sends, replies, loops and forwards across an epoch":
    # Every node runs its own clock. 1 s ticks give each node a handful of
    # ticks in each epoch of the run, far below the origination share of 333.
    # The provider announces the epochs, so `epochDuration` only sets the queue
    # limit, the supply target and the proof allowance. The provider never
    # rate-limits, so every tick and forward gets a proof.
    let echoProto = EchoProtocol.new()
    let infos = MixNodeInfo.generateRandomMany(5, rng())
    var nodes: seq[MixProtocol]
    var clocks: seq[LoopCountingClock]
    var providers: seq[ReclaimCountingSpamProtection]
    for info in infos:
      let spam = newReclaimCountingSpamProtection()
      let ct = LoopCountingClock.new(
        rng = rng(),
        totalSlots = 1000,
        baseSlots = 1000,
        epochDuration = 3.seconds,
        tickMean = 1.seconds,
      )
      let switch = createSwitch(info.multiAddr, Opt.some(info.libp2pPrivKey))
      let node = MixProtocol.new(
        info,
        switch,
        spamProtection = Opt.some(SpamProtection(spam)),
        delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
        coverTraffic = Opt.some(CoverTraffic(ct)),
      )
      node.registerDestReadBehavior(echoProto.codec, readLp(EchoMaxReadLen))
      switch.mount(node)
      node.nodePool.add(infos.includeAllExcept(info))
      nodes.add(node)
      clocks.add(ct)
      providers.add(spam)
    nodes[^1].switch.mount(echoProto)
    # The DoS protection announces the epochs.
    for spam in providers:
      spam.notifyEpochChange(1)
    startAndDeferStop(nodes)
    let exhaustedBefore = errorCount("Intermediate", "SLOT_EXHAUSTED")

    check (await nodes[0].echoThrough(nodes[^1], echoProto.codec, @[1.byte])) ==
      @[1.byte]
    # Each node's loops return, and every node forwards the others' packets. One
    # slot more than the exit's reply takes shows a forward on the exit too.
    checkUntilTimeout:
      clocks.allIt(it.loopReturns > 0)
      clocks.allIt(
        it.slotPool.availableSlots(Forward) < it.slotPool.forwardingShare - 1
      )

    let loopsAtEpoch2 = clocks.mapIt(it.loopReturns)
    for spam in providers:
      spam.notifyEpochChange(2)
    check (await nodes[0].echoThrough(nodes[^1], echoProto.codec, @[2.byte])) ==
      @[2.byte]
    # In the new epoch every node ticks and forwards again, and loops still
    # return.
    checkUntilTimeout:
      clocks.loopsReturnedSince(loopsAtEpoch2)
      clocks.allIt(it.slotPool.availableSlots(Tick) < it.slotPool.originationShare)
      clocks.allIt(
        it.slotPool.availableSlots(Forward) < it.slotPool.forwardingShare - 1
      )

    for ct in clocks:
      await ct.stop()
    check:
      clocks.allIt(it.slotPool.epoch == 2)
      clocks.allIt(it.silentTicks == 0)
      errorCount("Intermediate", "SLOT_EXHAUSTED") == exhaustedBefore

  test "MixProtocol wires SpamProtection epoch changes to cover traffic":
    let sp = newRateLimitSpamProtection(100)
    let ct = PoissonRateCoverTraffic.new(rng = rng())
    discard newSpamCoverNode(sp, ct)

    while ct.slotPool.claimSlot(Tick).isSome:
      discard
    check ct.slotPool.availableSlots(Tick) == 0

    sp.notifyEpochChange(42)
    check:
      ct.slotPool.epoch == 42
      ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare

  asyncTest "with SpamProtection the clock takes epochs only from it":
    let sp = newRateLimitSpamProtection(100)
    let ct = PoissonRateCoverTraffic.new(
      rng = rng(), epochDuration = 20.milliseconds, tickMean = 1.hours
    )
    ct.supplyTarget = 0
    discard newSpamCoverNode(sp, ct)
    # Announced before `start`, because a local timer numbers on from the epoch
    # it starts in. The pool ignores the lower epochs of a timer started at 0.
    sp.notifyEpochChange(42)
    await ct.start()
    defer:
      await ct.stop()

    # Several local epoch durations, so a running local timer would have
    # advanced the epoch.
    await sleepAsync(100.milliseconds)
    check ct.slotPool.epoch == 42

  asyncTest "a node with cover traffic exports no SURB, reply timeout or origination metrics":
    const TestCodec = "/mix/test/cover-surb/1.0.0"
    let ct = newManualClock(totalSlots = 4 * PathLength, epoch = 1)
    let nodes = await setupMixNodes(5, cover = Opt.some(CoverTraffic(ct)))
    nodes[0].registerDestReadBehavior(TestCodec, readLp(1024))
    startAndDeferStop(nodes)

    let active = mix_surb_creds_active.value()
    defer:
      mix_surb_creds_active.set(active)
    mix_surb_creds_active.set(-1)
    let timeoutsBefore = mix_reply_timeouts.value()
    let originationsBefore = forwardedCount("Origination")
    let conn = nodes[0]
      .toConnection(
        nodes[4].toMixDestination(),
        TestCodec,
        MixParameters(
          expectReply: Opt.some(true),
          numSurbs: Opt.some(byte(1)),
          replyTimeout: Opt.some(20.milliseconds),
        ),
      )
      .expect("could not build connection")
    defer:
      await conn.close()

    # The send registers its SURB credentials, and no reply comes back.
    let writing = conn.writeLp(@[1.byte])
    checkUntilTimeout:
      ct.queue.len == 1
    await ct.serveTick()
    await writing.wait(2.seconds)
    expect LPStreamEOFError:
      discard await conn.readLp(1024).wait(2.seconds)
    check:
      mix_surb_creds_active.value() == -1
      mix_reply_timeouts.value() == timeoutsBefore
      forwardedCount("Origination") == originationsBefore

  asyncTest "a node without cover traffic sends without a tick":
    let nodes = await setupMixNodes(5)
    startAndDeferStop(nodes)

    check nodes[0].coverTraffic.isNone

    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)

    let incoming = newAsyncQueue[seq[byte]]()
    let sendRes = await nodes[0].anonymizeLocalProtocolSend(
      incoming, @[1.byte, 2, 3], "/test/1.0.0", destNode.toMixDestination(), 0
    )
    check sendRes.isOk

    let receivedMsg = await nrProto.receivedMessages.get().wait(2.seconds)
    check receivedMsg.data.len > 0

type HeldProofs = ref object of ReclaimCountingSpamProtection
  ## Holds one proof until `hold` fires, whatever cancels it.
  hold: AsyncEvent
  holding: bool

method generateProofAsync(
    self: HeldProofs, bindingData: seq[byte]
): Future[Result[ProofResult, string]] {.async: (raises: [CancelledError]).} =
  let hold = self.hold
  if not hold.isNil:
    self.hold = nil
    self.holding = true
    await noCancel hold.wait()
    self.holding = false
  inc self.generateCount
  return ok(ProofResult(proof: newSeq[byte](self.proofSize)))

const
  BaseSlots = 4 * PathLength
  ManualConf = CoverConf(baseSlots: BaseSlots, tickMean: 100.weeks)
    ## A clock that does not tick by itself during a test.
  NotUsable = MixMembership(state: MixMembershipState.Unusable)

func ready(rateLimit: uint64): MixMembership =
  MixMembership(state: MixMembershipState.Ready, rateLimit: rateLimit)

func clock(node: MixProtocol): PoissonRateCoverTraffic =
  PoissonRateCoverTraffic(node.coverTraffic.get())

proc newHeldProofs(membership = MixMembership()): HeldProofs =
  let sp = HeldProofs(
    proofSize: newReclaimCountingSpamProtection().proofSize, epochDuration: 60.seconds
  )
  sp.setMembership(membership)
  sp

proc newConfNode(
    membership = MixMembership(),
    conf = ManualConf,
    delays: DelayStrategy = NoSamplingDelayStrategy.new(rng()),
): (MixProtocol, HeldProofs) =
  ## A node that runs the cover traffic of `conf`, alone and not started.
  let info = MixNodeInfo.generateRandom(0, rng())
  let sp = newHeldProofs(membership)
  let node = MixProtocol.new(
    info,
    createSwitch(info.multiAddr, Opt.some(info.libp2pPrivKey)),
    spamProtection = Opt.some(SpamProtection(sp)),
    delayStrategy = Opt.some(delays),
    coverConf = Opt.some(conf),
  )
  (node, sp)

proc newConfNetwork(membership: MixMembership): (seq[MixProtocol], seq[HeldProofs]) =
  ## Five nodes. All but the first, which has no cover traffic, run that of
  ## `ManualConf`.
  let infos = MixNodeInfo.generateRandomMany(5, rng())
  var nodes: seq[MixProtocol]
  var providers: seq[HeldProofs]
  for i, info in infos:
    let sp = newHeldProofs(membership)
    let switch = createSwitch(info.multiAddr, Opt.some(info.libp2pPrivKey))
    let conf =
      if i == 0:
        Opt.none(CoverConf)
      else:
        Opt.some(ManualConf)
    let node = MixProtocol.new(
      info,
      switch,
      spamProtection = Opt.some(SpamProtection(sp)),
      delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
      coverConf = conf,
    )
    switch.mount(node)
    node.nodePool.add(infos.includeAllExcept(info))
    nodes.add(node)
    providers.add(sp)
  (nodes, providers)

proc holdTickProof(ct: PoissonRateCoverTraffic, sp: HeldProofs): AsyncEvent =
  ## Lets the tick loop of `ct` take an origination, whose proof waits for the
  ## returned event.
  let hold = newAsyncEvent()
  sp.hold = hold
  discard ct.submit(ReadyPacket(packet: newSeq[byte](PacketSize))).expect("submitted")
  ct.pendingTicks += 1
  ct.tickEvent.fire()
  hold

type StuckCover = ref object of CoverTraffic
  ## Cover traffic whose stop waits for `gate`.
  gate: AsyncEvent

method start(ct: StuckCover) {.async: (raises: [CancelledError]).} =
  discard

method stop(ct: StuckCover) {.async: (raises: []).} =
  await noCancel ct.gate.wait()

suite "Cover Traffic - Membership":
  asyncTeardown:
    checkTrackers()

  asyncTest "without a reported membership sends, forwards and replies are rejected":
    let (nodes, providers) = newConfNetwork(MixMembership())
    startAndDeferStop(nodes)
    let
      unusableBefore = errorCount("Intermediate", "MEMBERSHIP_NOT_USABLE")
      exhaustedBefore = errorCount("Intermediate", "SLOT_EXHAUSTED")
      rejectedBefore = forwardClaimsRejected()

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      errorCount("Intermediate", "MEMBERSHIP_NOT_USABLE") == unusableBefore + 1
    check:
      errorCount("Intermediate", "SLOT_EXHAUSTED") == exhaustedBefore
      forwardClaimsRejected() == rejectedBefore

    let surb = nodes.replySurb()
    let metricsBefore = mixMetrics()
    let reply = await nodes[4].sendSurbReply(surb, @[2.byte]).wait(2.seconds)
    check:
      reply.error == "could not send reply: the membership is not usable"
      mixMetrics() == metricsBefore
      (await nodes.sendFromLast().wait(2.seconds)).error ==
        "Origination clock is not running"
      nodes[1 .. 4].allIt(not it.clock().running)
      # No proof was asked for.
      providers[1 .. 4].allIt(it.generateCount == 0)

  asyncTest "a membership that becomes ready starts the clock and admits forwards":
    let (nodes, providers) = newConfNetwork(MixMembership())
    startAndDeferStop(nodes)
    # The epoch has begun, and the clock does not wait for the next one.
    for sp in providers:
      sp.notifyEpochChange(1)
      sp.setMembership(ready(BaseSlots))
    check nodes[1 .. 4].allIt(it.clock().running)

    check (await nodes.sendToLast()).isOk
    # Two of nodes[1 .. 3] forward the packet to the exit.
    checkUntilTimeout:
      providers.toOpenArray(1, 3).sumIt(it.generateCount) == 2

  asyncTest "a send while the clock is stopped builds no packet":
    let delays = newCountingDelayStrategy()
    let nodes = await setupMixNodes(
      5,
      spamProtectionRateLimit = Opt.some(BaseSlots),
      delayStrategy = Opt.some(DelayStrategy(delays)),
      coverConf = Opt.some(ManualConf),
    )
    startAndDeferStop(nodes)
    nodes[4].spamProtection.get().setMembership(NotUsable)
    # The loop builds of the running clocks have ended.
    checkUntilTimeout:
      nodes[0 .. 3].allIt(it.clock().loopSupply.len == it.clock().supplyTarget)

    let drawsBefore = delays.entries
    check:
      (await nodes.sendFromLast().wait(2.seconds)).error ==
        "Origination clock is not running"
      delays.entries == drawsBefore

  asyncTest "a rate limit below baseSlots stops the clock and never reaches the slot pool":
    let (node, sp) = newConfNode(ready(BaseSlots - 1))
    await node.start()
    let ct = node.clock()
    check:
      not ct.running
      ct.slotPool.totalSlots == BaseSlots

    sp.setMembership(ready(BaseSlots + 5))
    check:
      ct.running
      ct.slotPool.totalSlots == BaseSlots + 5

    # A drop below it stops the clock at once.
    sp.setMembership(ready(BaseSlots - 1))
    check not ct.running
    sp.notifyEpochChange(1)
    check ct.slotPool.totalSlots == BaseSlots + 5
    await node.stop()

  asyncTest "a new rate limit keeps the clock, queue and supply, and applies at the next epoch":
    let (node, sp) = newConfNode(ready(20))
    await node.start()
    sp.notifyEpochChange(1)
    let ct = node.clock()
    ct.loopSupply.addLast(ReadyPacket())
    let sent = ct.submit(ReadyPacket()).expect("submitted")
    discard ct.slotPool.claimSlot(Forward)

    sp.setMembership(ready(50))
    check:
      ct.running
      ct.slotPool.totalSlots == 20
    sp.notifyEpochChange(2)
    check:
      node.clock() == ct
      ct.running
      not sent.finished
      ct.queue.len == 1
      ct.loopSupply.len == 1
      ct.slotPool.availableSlots(Forward) == 50 - originationShareFor(BaseSlots)
      ct.slotPool.availableSlots(Tick) == originationShareFor(BaseSlots)
    await node.stop()

  asyncTest "a membership regained in the same epoch keeps the counts and the limit":
    let (node, sp) = newConfNode(ready(20))
    await node.start()
    sp.notifyEpochChange(1)
    let ct = node.clock()
    discard ct.slotPool.claimSlot(Tick)
    let sent = ct.submit(ReadyPacket()).expect("submitted")

    sp.setMembership(NotUsable)
    check:
      not ct.running
      (await sent.wait(2.seconds)).error == "Cover traffic stopped"
    sp.setMembership(ready(30))
    checkUntilTimeout:
      ct.running
    check:
      ct.slotPool.totalSlots == 20
      ct.slotPool.availableSlots(Tick) == originationShareFor(BaseSlots) - 1
    sp.notifyEpochChange(2)
    check ct.slotPool.totalSlots == 30
    await node.stop()

  test "a rate limit beyond the slot range is capped":
    let (node, _) = newConfNode(ready(uint64.high))
    check node.clock().slotPool.totalSlots == int(int32.high)

  asyncTest "a membership regained while a proof holds the stop restarts the clock after it":
    let (nodes, providers) = newConfNetwork(ready(BaseSlots))
    startAndDeferStop(nodes)
    let ct = nodes[4].clock()
    let hold = ct.holdTickProof(providers[4])
    checkUntilTimeout:
      providers[4].holding

    providers[4].setMembership(NotUsable)
    check not ct.running
    providers[4].setMembership(ready(BaseSlots))
    check:
      not ct.running
      # The membership is usable, so replies need not wait for the clock.
      (await nodes[4].sendSurbReply(nodes.replySurb(), @[2.byte]).wait(2.seconds)).isOk
      not ct.running

    hold.fire()
    checkUntilTimeout:
      ct.running

  asyncTest "a membership lost again while a proof holds the stop leaves the clock stopped":
    let (node, sp) = newConfNode(ready(BaseSlots))
    await node.start()
    let ct = node.clock()
    let hold = ct.holdTickProof(sp)
    checkUntilTimeout:
      sp.holding

    sp.setMembership(NotUsable)
    sp.setMembership(ready(BaseSlots))
    sp.setMembership(NotUsable)
    hold.fire()
    checkUntilTimeout:
      node.cover.driving.finished
    check not ct.running
    await node.stop()

  asyncTest "a membership that becomes ready while the node stops does not start the clock":
    let (node, sp) = newConfNode(ready(BaseSlots))
    await node.start()
    let ct = node.clock()
    let hold = ct.holdTickProof(sp)
    checkUntilTimeout:
      sp.holding

    let stopping = node.stop()
    sp.setMembership(NotUsable)
    sp.setMembership(ready(BaseSlots))
    hold.fire()
    await stopping.wait(2.seconds)
    check:
      node.cover.driving.finished
      not ct.running

  asyncTest "a proof that ignores cancellation delays the next start until it ends":
    # The first stop waits for the whole `CoverStopTimeout`.
    let sp = newHeldProofs()
    let ct = newManualClock()
    let node = newSpamCoverNode(sp, ct)
    await node.start()
    let hold = ct.holdTickProof(sp)
    checkUntilTimeout:
      sp.holding
    await node.stop().wait(8.seconds)

    let starting = node.start()
    # Nothing marks a start that does not happen, so give it a few turns.
    await sleepAsync(50.milliseconds)
    check:
      not starting.finished
      not ct.running
    hold.fire()
    await starting.wait(2.seconds)
    check ct.checkAccepting().isOk
    await node.stop()

  asyncTest "a cover stop that does not end holds the node stop for a bounded time only":
    let info = MixNodeInfo.generateRandom(0, rng())
    let ct = StuckCover(
      slotPool: SlotPool.new(BaseSlots, originationShareFor(BaseSlots)),
      gate: newAsyncEvent(),
    )
    let node = MixProtocol.new(
      info,
      createSwitch(info.multiAddr, Opt.some(info.libp2pPrivKey)),
      delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
      coverTraffic = Opt.some(CoverTraffic(ct)),
    )
    await node.start()

    let started = Moment.now()
    await node.stop()
    let waited = Moment.now() - started
    check:
      waited >= 4.seconds
      waited < 8.seconds
    ct.gate.fire()
    checkUntilTimeout:
      node.cover.driving.finished

  asyncTest "a passed-in cover runs once start returns, whatever the membership":
    let ct = newManualClock(epoch = 1)
    # The provider never reports a membership.
    let nodes = await setupMixNodes(
      5,
      spamProtectionRateLimit = Opt.some(100),
      cover = Opt.some(CoverTraffic(ct)),
      coverAt = 4,
    )
    startAndDeferStop(nodes)
    check:
      nodes[4].spamProtection.get().membership().state == MixMembershipState.Awaiting
      ct.submit(ReadyPacket()).isOk
      (await nodes[4].sendSurbReply(nodes.replySurb(), @[2.byte]).wait(2.seconds)).isOk

  test "a node with a cover config hides its counts before its membership is ready":
    let (node, sp) = newConfNode()
    check:
      node.countsHidden()
      node.exitLayer.countsHidden
      node.surbStore.countsHidden
      node.tagManager.countsHidden
      sp.epochChangeCallbacks.len == 1

  asyncTest "an epoch announced again, or an earlier one, does not refill the slot pool":
    let (node, sp) = newConfNode(ready(BaseSlots))
    sp.notifyEpochChange(5)
    let pool = node.clock().slotPool
    while pool.claimSlot(Tick).isSome:
      discard

    sp.notifyEpochChange(5)
    sp.notifyEpochChange(4)
    check:
      pool.epoch == 5
      pool.availableSlots(Tick) == 0

    sp.notifyEpochChange(6)
    check pool.availableSlots(Tick) == originationShareFor(BaseSlots)

  asyncTest "a host callback sees the membership after cover followed it":
    let (node, sp) = newConfNode()
    await node.start()
    var seen: seq[(MixMembershipState, bool)]
    sp.registerOnMembershipChange(
      proc(m: MixMembership) {.gcsafe, raises: [].} =
        seen.add((m.state, node.clock().running))
    )
    sp.setMembership(ready(20))
    sp.setMembership(ready(20))
    sp.setMembership(NotUsable)
    check seen ==
      @[(MixMembershipState.Ready, true), (MixMembershipState.Unusable, false)]
    await node.stop()

  asyncTest "the clocks of a cover config send loops through running nodes":
    let nodes = await setupMixNodes(
      5,
      spamProtectionRateLimit = Opt.some(1000),
      delayStrategy = Opt.some(DelayStrategy(FixedDelayStrategy(delay: 0))),
      coverConf = Opt.some(CoverConf(baseSlots: 30, tickMean: 500.milliseconds)),
    )
    startAndDeferStop(nodes)
    checkUntilTimeout:
      nodes.allIt(
        it.clock().slotPool.availableSlots(Forward) < 1000 - originationShareFor(30)
      )

  test "a ready membership without a rate limit is refused":
    let sp = newRateLimitSpamProtection(100)
    expect AssertionDefect:
      sp.setMembership(MixMembership(state: MixMembershipState.Ready))
    check sp.membership().state == MixMembershipState.Awaiting

  test "a cover config sets the clock's parameters":
    let (node, _) =
      newConfNode(conf = CoverConf(baseSlots: 60, tickMean: 7.seconds, queueLimit: 3))
    let ct = node.clock()
    check:
      ct.epochDuration == 60.seconds
      ct.tickMean == 7.seconds
      ct.queueLimit == 3
      ct.slotPool.originationShare == originationShareFor(60)
    # A looser tolerance admits more ticks per epoch, so the mean is shorter.
    let (strict, _) = newConfNode(conf = CoverConf())
    let (loose, _) = newConfNode(conf = CoverConf(silentEpochTolerance: 0.2))
    check loose.clock().tickMean < strict.clock().tickMean

  test "a cover config needs spam protection that has an epoch length":
    proc newNode(
        sp: Opt[SpamProtection], cover = Opt.none(CoverTraffic), conf = CoverConf()
    ) =
      let info = MixNodeInfo.generateRandom(0, rng())
      discard MixProtocol.new(
        info,
        createSwitch(info.multiAddr, Opt.some(info.libp2pPrivKey)),
        spamProtection = sp,
        coverTraffic = cover,
        coverConf = Opt.some(conf),
      )

    let sp = Opt.some(SpamProtection(newHeldProofs()))
    expect AssertionDefect:
      newNode(Opt.none(SpamProtection))
    expect AssertionDefect:
      newNode(Opt.some(SpamProtection(newRateLimitSpamProtection(100))))
    expect AssertionDefect:
      newNode(sp, cover = Opt.some(CoverTraffic(newManualClock())))
    expect AssertionDefect:
      newNode(sp, conf = CoverConf(baseSlots: PathLength - 1))
