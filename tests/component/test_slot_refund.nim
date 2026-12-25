# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, results, sequtils
import std/[importutils, tables]
import libp2p/[protocols/protocol, peerid, switch, builders, varint, dialer]
import libp2p_mix
import libp2p_mix/[mix_node, mix_protocol, multiaddr, serialization, sphinx]
import libp2p_mix/cover_traffic {.all.}
import libp2p_mix/delay_strategy
import libp2p_mix/spam_protection

import ../tools/[lifecycle, unittest, crypto]
import ../[utils, spam_protection_impl]

privateAccess(MixProtocol)
privateAccess(PoissonRateCoverTraffic)
privateAccess(SlotPool)

const
  TestCodec = "/mix/test/slot-refund/1.0.0"
  ReplyPayload = @[1.byte, 2, 3]

proc setupCountingNodes(
    numNodes: int
): tuple[nodes: seq[MixProtocol], spam: seq[ReclaimCountingSpamProtection]] =
  ## setupMixNodes cannot hand back the spam protection instances, and these
  ## tests need to observe what each node reclaims.
  let nodeInfos = MixNodeInfo.generateRandomMany(numNodes, rng())
  for mixNodeInfo in nodeInfos:
    let
      switch = createSwitch(mixNodeInfo.multiAddr, Opt.some(mixNodeInfo.libp2pPrivKey))
      spam = newReclaimCountingSpamProtection()
      node = MixProtocol.new(
        mixNodeInfo,
        switch,
        spamProtection = Opt.some(SpamProtection(spam)),
        delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
      )
    node.registerDestReadBehavior(TestCodec, readLp(1024))
    switch.mount(node)
    node.nodePool.add(nodeInfos.includeAllExcept(mixNodeInfo))
    result.nodes.add(node)
    result.spam.add(spam)

proc attachCover(node: MixProtocol): PoissonRateCoverTraffic =
  ## A slot pool for the forwards under test. The clock stays off, and epochs
  ## change when a test says so.
  # Set after `init`, so no cover callbacks are wired and the exit layer and
  # SURB store keep their counts; the tests here need only the slot pool.
  let ct = newManualClock(totalSlots = 4 * PathLength, epoch = 1)
  node.coverTraffic = Opt.some(CoverTraffic(ct))
  ct

func forwardsClaimed(ct: PoissonRateCoverTraffic): int =
  ct.slotPool.forwardingShare - ct.slotPool.availableSlots(Forward)

func ticksClaimed(ct: PoissonRateCoverTraffic): int =
  ct.slotPool.originationShare - ct.slotPool.availableSlots(Tick)

proc sendToExit(nodes: seq[MixProtocol]) {.async.} =
  ## With 5 nodes the path is two of nodes[1 .. 3] in random order, then the
  ## exit nodes[4], so the second of those two forwards to the exit.
  let res = await nodes[0].anonymizeLocalProtocolSend(
    newAsyncQueue[seq[byte]](),
    @[1.byte],
    TestCodec,
    MixDestination.exitNode(nodes[4].switch.peerInfo.peerId),
    0,
  )
  check res.isOk

suite "Slot refund - forward":
  asyncTeardown:
    checkTrackers()

  asyncTest "failed first dial refunds the slot and reclaims the proof":
    let (nodes, spam) = setupCountingNodes(5)
    await startNodes(nodes)
    defer:
      await stopNodes(nodes)
    let hops = nodes[1 .. 3].mapIt(it.attachCover())

    await nodes[4].switch.stop()
    await nodes.sendToExit()
    checkUntilTimeoutCustom(5.seconds, 10.milliseconds):
      spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 1

    # The first hop's forward went out; the second hop's dial failed
    check hops.sumIt(it.forwardsClaimed) == 1

  asyncTest "failure after a write attempt keeps the slot and the proof spent":
    let (nodes, spam) = setupCountingNodes(5)
    await startNodes(nodes)
    defer:
      await stopNodes(nodes)

    # Establish every possible second hop's cached stream directly. Random
    # warm-up messages can still be in flight when accounting is enabled.
    let exitPeer = nodes[4].switch.peerInfo.peerId
    var readers: seq[Future[void]]
    for node in nodes[1 .. 3]:
      let conn = await node.switch.dial(
        exitPeer,
        @[nodes[4].localMixPubInfo().expect("local mix info").multiAddr],
        @[MixProtocolID],
      )
      node.connPool[exitPeer] = conn
      readers.add(conn.readUntilEnd())

    let hops = nodes[1 .. 3].mapIt(it.attachCover())
    await nodes[4].switch.stop()
    checkUntilTimeoutCustom(5.seconds, 10.milliseconds):
      nodes[1 .. 3].allIt(it.connPool[exitPeer].closed())
    await allFutures(readers)

    await nodes.sendToExit()
    # Proof generation shows both relays received the packet; then wait for
    # their owned forwarding tasks to finish before checking final accounting.
    checkUntilTimeoutCustom(5.seconds, 10.milliseconds):
      spam.toOpenArray(1, 3).sumIt(it.generateCount) == 2
      nodes[1 .. 3].allIt(it.ongoingMixMessages.len == 0)

    check hops.sumIt(it.forwardsClaimed) == 2
    check spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 0

type
  FakeSpamProtection = ref object of ReclaimCountingSpamProtection
    ## Counts its proofs, gives each one its own token and keeps the tokens that
    ## Mix reclaims. With `finish` set, a proof starts and waits for that event.
    generated: int
    reclaimed: seq[seq[byte]]
    finish: AsyncEvent
    started: bool
    failing: bool
    failures: int
    wrongSize: bool
    noToken: bool

  FailingStream = ref object of Connection
    ## A stream whose writes and reads fail, as on a closed stream.

  FailingDialer = ref object of Dialer
    ## Opens a FailingStream for every dial, with no connection.

method generateProofAsync(
    self: FakeSpamProtection, bindingData: seq[byte]
): Future[Result[ProofResult, string]] {.async: (raises: [CancelledError]).} =
  if not self.finish.isNil:
    self.started = true
    await self.finish.wait()
  if self.failing:
    inc self.failures
    return err("no proof")
  inc self.generated
  let size = self.proofSize + ord(self.wrongSize)
  let token =
    if self.noToken:
      newSeq[byte]()
    else:
      @[byte(self.generated)]
  return ok(ProofResult(proof: newSeq[byte](size), token: token))

method reclaimProofToken(
    self: FakeSpamProtection, token: seq[byte]
) {.gcsafe, raises: [].} =
  self.reclaimed.add(token)
  inc self.reclaimCount

method write(
    self: FailingStream, msg: sink seq[byte]
): Future[void] {.async: (raises: [CancelledError, LPStreamError]).} =
  raise newLPStreamClosedError()

method readOnce(
    self: FailingStream, pbytes: pointer, nbytes: int
): Future[int] {.async: (raises: [CancelledError, LPStreamError]).} =
  raise newLPStreamClosedError()

method dial(
    self: FailingDialer,
    peerId: PeerId,
    addrs: seq[MultiAddress],
    protos: seq[string],
    forceDial = false,
): Future[Stream] {.async: (raises: [DialFailedError, CancelledError]).} =
  let stream = FailingStream(peerId: peerId, dir: Direction.Out)
  stream.initStream()
  return stream

const LongWait = Delay(60_000)

proc setupNodes(
    numNodes: int, withSpam = true, coverAt = -1
): tuple[
  nodes: seq[MixProtocol],
  spam: seq[FakeSpamProtection],
  delays: seq[FixedDelayStrategy],
] =
  ## Like setupCountingNodes, but the test controls the proofs and the wait.
  ## The node at `coverAt` gets an origination clock through `MixProtocol.new`,
  ## whose ticks and epochs change only when the test says so.
  let nodeInfos = MixNodeInfo.generateRandomMany(numNodes, rng())
  var
    nodes = newSeq[MixProtocol]()
    providers = newSeq[FakeSpamProtection]()
    delays = newSeq[FixedDelayStrategy]()
  for i, mixNodeInfo in nodeInfos:
    let
      switch = createSwitch(mixNodeInfo.multiAddr, Opt.some(mixNodeInfo.libp2pPrivKey))
      spam = FakeSpamProtection(proofSize: newReclaimCountingSpamProtection().proofSize)
      delay = FixedDelayStrategy()
      cover =
        if i == coverAt:
          Opt.some(CoverTraffic(newManualClock(totalSlots = 4 * PathLength, epoch = 1)))
        else:
          Opt.none(CoverTraffic)
      node = MixProtocol.new(
        mixNodeInfo,
        switch,
        spamProtection =
          if withSpam:
            Opt.some(SpamProtection(spam))
          else:
            Opt.none(SpamProtection),
        delayStrategy = Opt.some(DelayStrategy(delay)),
        coverTraffic = cover,
      )
    node.registerDestReadBehavior(TestCodec, readLp(1024))
    switch.mount(node)
    node.nodePool.add(nodeInfos.includeAllExcept(mixNodeInfo))
    nodes.add(node)
    providers.add(spam)
    delays.add(delay)
  (nodes, providers, delays)

proc clock(node: MixProtocol): PoissonRateCoverTraffic =
  PoissonRateCoverTraffic(node.coverTraffic.get())

proc peerId(node: MixProtocol): PeerId =
  node.switch.peerInfo.peerId

proc stopReplyHops(nodes: seq[MixProtocol]) {.async.} =
  ## Stops every node a reply SURB may name as its first hop, so its first dial
  ## fails.
  for node in nodes[0 ..^ 2]:
    await node.switch.stop()

proc breakCachedStreams(nodes, hops: seq[MixProtocol]) {.async.} =
  ## Gives every node a cached stream to each of `hops` and then closes the
  ## connections, so the next write to any of these streams fails.
  var readers: seq[Future[void]]
  for node in nodes:
    for hop in hops.filterIt(it != node):
      let conn = await node.switch.dial(
        hop.peerId, @[hop.switch.peerInfo.addrs[0]], @[MixProtocolID]
      )
      node.connPool[hop.peerId] = conn
      readers.add(conn.readUntilEnd())
  for node in nodes:
    for hop in hops.filterIt(it != node):
      await node.switch.disconnect(hop.peerId)
  await allFutures(readers)

proc redirectHops(node: MixProtocol, hops: seq[MixProtocol], server: HoldingServer) =
  ## Makes `node` dial `server` in place of every one of `hops`.
  for hop in hops:
    node.switch.peerStore[AddressBook][hop.peerId] = @[server.address()]
    node.switch.peerStore[LastSeenOutboundBook][hop.peerId] = Opt.some(server.address())

proc closedServer(): Future[HoldingServer] {.async.} =
  ## A server that refuses every dial.
  let server = HoldingServer.new()
  await server.close()
  return server

proc failWrites(node: MixProtocol) =
  ## Makes every write of `node` to a hop fail. The node opens a new stream
  ## after the first failure, and the write to that stream fails too.
  let switch = node.switch
  switch.dialer = FailingDialer.new(
    switch.peerInfo.peerId, switch.connManager, switch.peerStore, switch.transports,
    switch.ms,
  )

proc redirectForwards(nodes: seq[MixProtocol], server: HoldingServer) {.async.} =
  ## Makes the first hop of `sendToLast` dial `server` for the hop after it. The
  ## sender reaches its first hop over an open connection, and its packet gives
  ## the address of `server` for the other hops.
  for hop in nodes[1 .. 3]:
    await nodes[0].switch.connect(hop.peerId, hop.switch.peerInfo.addrs)
  nodes[0].redirectHops(nodes[1 .. 3], server)

suite "Slot refund - packet stages":
  asyncTeardown:
    checkTrackers()

  asyncTest "send cancelled without cover traffic reclaims proof":
    let (nodes, spam, delays) = setupNodes(5)
    startAndDeferStop(nodes)
    delays[0].delay = LongWait

    let send = nodes.sendToLast()
    checkUntilTimeout:
      spam[0].generated == 1

    await send.cancelAndWait()
    check spam[0].reclaimCount == 1

  asyncTest "send cancelled as proof finishes without cover traffic reclaims proof":
    let (nodes, spam, delays) = setupNodes(5)
    startAndDeferStop(nodes)
    delays[0].delay = LongWait
    spam[0].finish = newAsyncEvent()

    let send = nodes.sendToLast()
    checkUntilTimeout:
      spam[0].started

    # The provider finishes the proof, and the cancel comes before the send
    # sees it.
    spam[0].finish.fire()
    await send.cancelAndWait()
    check:
      spam[0].generated == 1
      spam[0].reclaimCount == 1

  asyncTest "send with failed proof without cover traffic fails":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    spam[0].failing = true

    check:
      (await nodes.sendToLast().wait(2.seconds)).isErr
      spam[0].failures == 1
      spam[0].reclaimCount == 0

  asyncTest "send with wrong proof size without cover traffic reclaims proof":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    spam[0].wrongSize = true

    check:
      (await nodes.sendToLast().wait(2.seconds)).isErr
      spam[0].reclaimed == @[@[1.byte]]

  asyncTest "send with failed first dial without cover traffic reclaims proof":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    nodes[0].redirectHops(nodes[1 .. 3], await closedServer())

    check:
      (await nodes.sendToLast().wait(2.seconds)).isErr
      spam[0].reclaimed == @[@[1.byte]]

  asyncTest "send cancelled in its first dial without cover traffic reclaims proof":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    let server = HoldingServer.new()
    defer:
      await server.close()
    nodes[0].redirectHops(nodes[1 .. 3], server)
    let errorsBefore = errorCount("Entry", "SEND_FAILED")

    let send = nodes.sendToLast()
    checkUntilTimeout:
      server.connections.len == 1
    await send.cancelAndWait()
    check:
      spam[0].reclaimed == @[@[1.byte]]
      errorCount("Entry", "SEND_FAILED") == errorsBefore

  asyncTest "cover packet with failed first dial without cover traffic reclaims proof":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    let refusing = (await closedServer()).address()

    check:
      (
        await nodes[0].sendCoverPacket(
          nodes[1].peerId, refusing, newSeq[byte](PacketSize)
        )
      ).isErr
      spam[0].reclaimed == @[@[1.byte]]

  asyncTest "reply with failed first dial without cover traffic reclaims proof":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    let surb = nodes.replySurb()
    await nodes.stopReplyHops()

    check:
      (await nodes[4].sendSurbReply(surb, ReplyPayload).wait(2.seconds)).isErr
      spam[4].reclaimed == @[@[1.byte]]

  asyncTest "send with failed write without cover traffic keeps its proof spent":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    nodes[0].failWrites()

    check:
      (await nodes.sendToLast().wait(2.seconds)).isErr
      spam[0].generated == 1
      spam[0].reclaimCount == 0

  asyncTest "send cancelled in its write without cover traffic keeps its proof spent":
    ## The first hop may have a packet whose write failed, so a cancel in the
    ## redial that follows returns nothing.
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    let server = HoldingServer.new()
    defer:
      await server.close()
    await breakCachedStreams(@[nodes[0]], nodes[1 .. 3])
    nodes[0].redirectHops(nodes[1 .. 3], server)

    let send = nodes.sendToLast()
    checkUntilTimeout:
      server.connections.len == 1
    await send.cancelAndWait()
    check:
      spam[0].generated == 1
      spam[0].reclaimCount == 0

  asyncTest "forward with failed dial without spam protection returns its slot":
    let (nodes, _, _) = setupNodes(5, withSpam = false)
    startAndDeferStop(nodes)
    await nodes.redirectForwards(await closedServer())
    let covers = nodes[1 .. 3].mapIt(it.attachCover())
    let dialFailuresBefore = errorCount("Intermediate", "DIAL_FAILED")

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      errorCount("Intermediate", "DIAL_FAILED") == dialFailuresBefore + 1
    check covers.sumIt(it.forwardsClaimed) == 0

  asyncTest "forward to an invalid next hop returns its slot":
    let (nodes, _, _) = setupNodes(5)
    startAndDeferStop(nodes)
    let ct = nodes[1].attachCover()
    let errorsBefore = errorCount("Intermediate", "INVALID_DEST")

    # The second hop's address bytes decode to no peer.
    let hopInfos = nodes[1 .. 3].mapIt(it.localMixPubInfo().expect("mix info"))
    let packet = wrapInSphinxPacket(
        newSeq[byte](MessageSize),
        hopInfos.mapIt(it.mixPubKey),
        @[NoDelay, NoDelay, NoDelay],
        @[
          Hop.init(
            multiAddrToBytes(hopInfos[0].peerId, hopInfos[0].multiAddr).expect("addr")
          ),
          Hop.init(newSeqWith(AddrSize, 0xFF'u8)),
          Hop.init(
            multiAddrToBytes(hopInfos[2].peerId, hopInfos[2].multiAddr).expect("addr")
          ),
        ],
        Hop(),
        rng(),
      )
      .expect("packet")
    check (
      await nodes[0].sendCoverPacket(
        hopInfos[0].peerId, hopInfos[0].multiAddr, packet.serialize()
      )
    ).isOk
    checkUntilTimeout:
      errorCount("Intermediate", "INVALID_DEST") == errorsBefore + 1
    check ct.forwardsClaimed == 0

  asyncTest "forward stopped in wait refunds slot and reclaims proof":
    let (nodes, spam, delays) = setupNodes(5)
    startAndDeferStop(nodes)
    let covers = nodes[1 .. 3].mapIt(it.attachCover())
    for strategy in delays[1 .. 3]:
      strategy.delay = LongWait

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      spam.toOpenArray(1, 3).sumIt(it.generated) == 1
    check covers.sumIt(it.forwardsClaimed) == 1

    for hop in nodes[1 .. 3]:
      await hop.stop()
    check:
      covers.sumIt(it.forwardsClaimed) == 0
      spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 1

  asyncTest "forward stopped in wait after failed proof keeps slot":
    let (nodes, spam, delays) = setupNodes(5)
    startAndDeferStop(nodes)
    let covers = nodes[1 .. 3].mapIt(it.attachCover())
    for strategy in delays[1 .. 3]:
      strategy.delay = LongWait
    for provider in spam[1 .. 3]:
      provider.failing = true

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      spam.toOpenArray(1, 3).sumIt(it.failures) == 1
    check covers.sumIt(it.forwardsClaimed) == 1

    for hop in nodes[1 .. 3]:
      await hop.stop()
    check:
      covers.sumIt(it.forwardsClaimed) == 1
      spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 0

  asyncTest "forward with wrong proof size keeps slot and reclaims proof":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    let covers = nodes[1 .. 3].mapIt(it.attachCover())
    for provider in spam[1 .. 3]:
      provider.wrongSize = true

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 1
    check:
      covers.sumIt(it.forwardsClaimed) == 1
      spam.toOpenArray(1, 3).sumIt(it.generated) == 1

  asyncTest "forward stopped during proof generation keeps slot":
    let (nodes, spam, delays) = setupNodes(5)
    startAndDeferStop(nodes)
    let covers = nodes[1 .. 3].mapIt(it.attachCover())
    for i in 1 .. 3:
      delays[i].delay = LongWait
      spam[i].finish = newAsyncEvent()

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      spam[1 .. 3].anyIt(it.started)
    check covers.sumIt(it.forwardsClaimed) == 1

    for hop in nodes[1 .. 3]:
      await hop.stop()
    check:
      covers.sumIt(it.forwardsClaimed) == 1
      spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 0

  asyncTest "forward with failed proof keeps slot":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    let covers = nodes[1 .. 3].mapIt(it.attachCover())
    for provider in spam[1 .. 3]:
      provider.failing = true

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      spam.toOpenArray(1, 3).sumIt(it.failures) == 1
    check:
      covers.sumIt(it.forwardsClaimed) == 1
      spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 0

  asyncTest "forward with failed dial refunds slot and reclaims proof":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    await nodes.redirectForwards(await closedServer())
    let covers = nodes[1 .. 3].mapIt(it.attachCover())

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 1
    check covers.sumIt(it.forwardsClaimed) == 0

  asyncTest "forward stopped in dial refunds slot and reclaims proof":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    let server = HoldingServer.new()
    defer:
      await server.close()
    await nodes.redirectForwards(server)
    let covers = nodes[1 .. 3].mapIt(it.attachCover())

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      server.connections.len == 1

    for hop in nodes[1 .. 3]:
      await hop.stop()
    check:
      covers.sumIt(it.forwardsClaimed) == 0
      spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 1

  asyncTest "forward past the forwarding share is dropped and counted":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    let covers = nodes[1 .. 3].mapIt(it.attachCover())
    for ct in covers:
      while ct.slotPool.claimSlot(Forward).isSome:
        discard
    let exhaustedBefore = errorCount("Intermediate", "SLOT_EXHAUSTED")
    let rejectedBefore = forwardClaimsRejected()

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      errorCount("Intermediate", "SLOT_EXHAUSTED") == exhaustedBefore + 1
    check:
      forwardClaimsRejected() == rejectedBefore + 1
      spam.toOpenArray(1, 3).sumIt(it.generated) == 0

  asyncTest "forward with failed dial and no proof token keeps slot":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    await nodes.redirectForwards(await closedServer())
    let covers = nodes[1 .. 3].mapIt(it.attachCover())
    for provider in spam[1 .. 3]:
      provider.noToken = true

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      spam.toOpenArray(1, 3).sumIt(it.generated) == 1
      nodes[1 .. 3].allIt(it.ongoingMixMessages.len == 0)
    check:
      covers.sumIt(it.forwardsClaimed) == 1
      spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 0

  asyncTest "forward claimed in an earlier epoch refunds neither its slot nor its proof":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    let server = HoldingServer.new()
    defer:
      await server.close()
    await nodes.redirectForwards(server)
    let covers = nodes[1 .. 3].mapIt(it.attachCover())

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      server.connections.len == 1

    # The slot count tests `SlotPool.returnSlot`, which ignores a claim from an
    # earlier epoch on its own, so only `reclaimCount == 0` tests the epoch
    # check in the refund.
    for ct in covers:
      ct.onEpochChange(2)
      check ct.slotPool.claimSlot(Forward).isSome
    for hop in nodes[1 .. 3]:
      await hop.stop()
    check:
      covers.sumIt(it.forwardsClaimed) == 3
      spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 0

  asyncTest "forward whose dial fails after its epoch ended refunds neither its slot nor its proof":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    await nodes.redirectForwards(await closedServer())
    let covers = nodes[1 .. 3].mapIt(it.attachCover())
    let finish = newAsyncEvent()
    for sp in spam[1 .. 3]:
      sp.finish = finish

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      spam[1 .. 3].anyIt(it.started)
    # The epoch ends while the proof is held.
    for ct in covers:
      ct.onEpochChange(2)
    finish.fire()
    checkUntilTimeout:
      spam.toOpenArray(1, 3).sumIt(it.generated) == 1
      nodes[1 .. 3].allIt(it.ongoingMixMessages.len == 0)
    check spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 0

  asyncTest "forward stopped in write keeps slot and proof":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    let server = HoldingServer.new()
    defer:
      await server.close()
    await breakCachedStreams(nodes[1 .. 3], nodes[1 .. 3])
    await nodes.redirectForwards(server)
    let covers = nodes[1 .. 3].mapIt(it.attachCover())

    check (await nodes.sendToLast()).isOk
    checkUntilTimeout:
      server.connections.len == 1

    for hop in nodes[1 .. 3]:
      await hop.stop()
    check:
      covers.sumIt(it.forwardsClaimed) == 1
      spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 0

  asyncTest "forward with failed write keeps slot and proof":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    for hop in nodes[1 .. 3]:
      hop.failWrites()
    let covers = nodes[1 .. 3].mapIt(it.attachCover())
    let errorsBefore = errorCount("Intermediate", "DIAL_FAILED")

    check (await nodes.sendToLast()).isOk
    # The forward path counts a failed write as DIAL_FAILED.
    checkUntilTimeout:
      errorCount("Intermediate", "DIAL_FAILED") == errorsBefore + 1
    check:
      covers.sumIt(it.forwardsClaimed) == 1
      spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 0

  asyncTest "successful forward keeps slot and proof":
    let (nodes, spam, _) = setupNodes(5)
    startAndDeferStop(nodes)
    let covers = nodes[1 .. 3].mapIt(it.attachCover())

    check (await nodes.sendToLast()).isOk
    # The first two hops forward the packet, and the third hop is the exit.
    checkUntilTimeout:
      covers.sumIt(it.forwardsClaimed) == 2
    check spam.toOpenArray(1, 3).sumIt(it.reclaimCount) == 0

  for scenario in [false, true]:
    let hasCover = scenario
    asyncTest "forwards are counted only without cover traffic, cover=" & $hasCover:
      let (nodes, _, _) = setupNodes(5)
      startAndDeferStop(nodes)
      if hasCover:
        for hop in nodes[1 .. 3]:
          discard hop.attachCover()
      let received = newAsyncEvent()
      nodes[^1]
        .registerMixDeliveryHandler(
          TestCodec,
          proc(delivery: MixDelivery) {.async: (raises: [CancelledError]).} =
            received.fire(),
        )
        .expect("register")
      let receivedBefore = receivedCount("Intermediate")
      let forwardedBefore = forwardedCount("Intermediate")

      # The packet reaches the exit once both intermediate nodes forwarded it.
      check (
        await nodes[0].send(
          MixDestination.exitNode(nodes[^1].peerId), TestCodec, @[1.byte]
        )
      ).isOk
      await received.wait().wait(2.seconds)
      checkUntilTimeout:
        nodes[1 .. 3].allIt(it.ongoingMixMessages.len == 0)
      let counted = if hasCover: 0.0 else: 2.0
      check:
        receivedCount("Intermediate") == receivedBefore + counted
        forwardedCount("Intermediate") == forwardedBefore + counted

suite "Slot refund - tick":
  asyncTeardown:
    checkTrackers()

  asyncTest "send cancelled while queued spends no slot and no proof":
    let (nodes, spam, _) = setupNodes(5, coverAt = 0)
    startAndDeferStop(nodes)
    let ct = nodes[0].clock()

    # One SURB, so the send holds reply credentials while it waits.
    let send = nodes[0].anonymizeLocalProtocolSend(
      newAsyncQueue[seq[byte]](), @[1.byte], TestCodec, nodes[^1].toMixDestination(), 1
    )
    checkUntilTimeout:
      ct.queue.len == 1
    check nodes[0].surbCredsLen == 1

    await send.cancelAndWait()
    check:
      ct.queue.len == 0
      ct.ticksClaimed == 0
      spam[0].generated == 0
      nodes[0].surbCredsLen == 0

  asyncTest "tick with failed proof keeps its slot and fails the send":
    let (nodes, spam, _) = setupNodes(5, coverAt = 0)
    startAndDeferStop(nodes)
    let ct = nodes[0].clock()
    spam[0].failing = true
    # Proof failures match the silent ticks, so they stay exported (Mix Cover
    # Traffic spec §9.2).
    let proofFailuresBefore = errorCount("Origination", "SPAM_PROOF_GEN_FAILED")

    let send = nodes.sendToLast()
    checkUntilTimeout:
      ct.queue.len == 1
    await ct.serveTick()
    check:
      (await send.wait(2.seconds)).isErr
      spam[0].failures == 1
      ct.ticksClaimed == 1
      ct.queue.len == 0
      spam[0].reclaimCount == 0
      errorCount("Origination", "SPAM_PROOF_GEN_FAILED") == proofFailuresBefore + 1

  asyncTest "tick with wrong proof size keeps its slot and reclaims the proof":
    let (nodes, spam, _) = setupNodes(5, coverAt = 0)
    startAndDeferStop(nodes)
    let ct = nodes[0].clock()
    spam[0].wrongSize = true

    let send = nodes.sendToLast()
    checkUntilTimeout:
      ct.queue.len == 1
    await ct.serveTick()
    check:
      (await send.wait(2.seconds)).isErr
      ct.ticksClaimed == 1
      ct.queue.len == 0
      spam[0].reclaimed == @[@[1.byte]]

  asyncTest "tick cancelled during proof generation keeps its slot":
    ## The provider may have used the message index of a proof that it did not
    ## finish, so the slot stays spent.
    let (nodes, spam, _) = setupNodes(5, coverAt = 0)
    startAndDeferStop(nodes)
    let ct = nodes[0].clock()
    spam[0].finish = newAsyncEvent()

    # One SURB, so the send holds reply credentials while its tick proves it.
    let send = nodes[0].anonymizeLocalProtocolSend(
      newAsyncQueue[seq[byte]](), @[1.byte], TestCodec, nodes[^1].toMixDestination(), 1
    )
    checkUntilTimeout:
      ct.queue.len == 1
    let tick = ct.serveTick()
    checkUntilTimeout:
      spam[0].started
    check nodes[0].surbCredsLen == 1

    await tick.cancelAndWait()
    check:
      (await send.wait(2.seconds)).isErr
      ct.ticksClaimed == 1
      spam[0].reclaimCount == 0
      nodes[0].surbCredsLen == 0

  asyncTest "tick write stopped in dial keeps its slot and its proof":
    let (nodes, spam, _) = setupNodes(5, coverAt = 0)
    startAndDeferStop(nodes)
    let server = HoldingServer.new()
    defer:
      await server.close()
    nodes[0].redirectHops(nodes[1 .. 3], server)
    let ct = nodes[0].clock()

    let send = nodes.sendToLast()
    checkUntilTimeout:
      ct.queue.len == 1
    await ct.serveTick()
    checkUntilTimeout:
      server.connections.len == 1
    check ct.ticksClaimed == 1

    await ct.stop()
    check:
      (await send.wait(2.seconds)).isErr
      ct.ticksClaimed == 1
      spam[0].reclaimCount == 0

  asyncTest "tick with failed dial keeps its slot and its proof and backs off the hop":
    let (nodes, spam, _) = setupNodes(5, coverAt = 0)
    startAndDeferStop(nodes)
    nodes[0].redirectHops(nodes[1 .. 3], await closedServer())
    let ct = nodes[0].clock()

    let send = nodes.sendToLast()
    checkUntilTimeout:
      ct.queue.len == 1
    await ct.serveTick()
    check:
      (await send.wait(2.seconds)).isErr
      ct.ticksClaimed == 1
      spam[0].reclaimCount == 0
      nodes[0].backedOffUntil.len == 1

  asyncTest "tick with failed write keeps its slot and its proof":
    let (nodes, spam, _) = setupNodes(5, coverAt = 0)
    startAndDeferStop(nodes)
    nodes[0].failWrites()
    let ct = nodes[0].clock()
    let errorsBefore = errorCount("Origination", "SEND_FAILED")

    let send = nodes.sendToLast()
    checkUntilTimeout:
      ct.queue.len == 1
    await ct.serveTick()
    check:
      (await send.wait(2.seconds)).isErr
      ct.ticksClaimed == 1
      spam[0].reclaimCount == 0
      errorCount("Origination", "SEND_FAILED") == errorsBefore

suite "Slot refund - reply":
  asyncTeardown:
    checkTrackers()

  asyncTest "sent reply keeps slot and proof":
    let (nodes, spam, _) = setupNodes(5, coverAt = 4)
    startAndDeferStop(nodes)

    check:
      (await nodes[4].sendSurbReply(nodes.replySurb(), ReplyPayload).wait(2.seconds)).isOk
      nodes[4].clock().forwardsClaimed == 1
      nodes[4].clock().ticksClaimed == 0
      spam[4].reclaimCount == 0

  asyncTest "reply with failed proof keeps slot and changes no metric":
    let (nodes, spam, _) = setupNodes(5, coverAt = 4)
    startAndDeferStop(nodes)
    let surb = nodes.replySurb()
    spam[4].failing = true

    let metricsBefore = mixMetrics()
    check:
      (await nodes[4].sendSurbReply(surb, ReplyPayload).wait(2.seconds)).isErr
      spam[4].failures == 1
      nodes[4].clock().forwardsClaimed == 1
      mixMetrics() == metricsBefore

  asyncTest "reply with failed first dial refunds slot and proof and changes no metric":
    let (nodes, spam, _) = setupNodes(5, coverAt = 4)
    startAndDeferStop(nodes)
    let surb = nodes.replySurb()
    await nodes.stopReplyHops()

    let metricsBefore = mixMetrics()
    check:
      (await nodes[4].sendSurbReply(surb, ReplyPayload).wait(2.seconds)).isErr
      nodes[4].clock().forwardsClaimed == 0
      spam[4].reclaimed == @[@[1.byte]]
      mixMetrics() == metricsBefore

  asyncTest "reply with failed first dial and no proof token keeps slot":
    let (nodes, spam, _) = setupNodes(5, coverAt = 4)
    startAndDeferStop(nodes)
    let surb = nodes.replySurb()
    await nodes.stopReplyHops()
    spam[4].noToken = true

    check:
      (await nodes[4].sendSurbReply(surb, ReplyPayload).wait(2.seconds)).isErr
      nodes[4].clock().forwardsClaimed == 1
      spam[4].reclaimCount == 0

  asyncTest "reply whose first dial fails after its epoch ended refunds neither its slot nor its proof":
    let (nodes, spam, _) = setupNodes(5, coverAt = 4)
    startAndDeferStop(nodes)
    let surb = nodes.replySurb()
    await nodes.stopReplyHops()
    spam[4].finish = newAsyncEvent()

    let reply = nodes[4].sendSurbReply(surb, ReplyPayload)
    checkUntilTimeout:
      spam[4].started
    # The epoch ends while the proof is held.
    nodes[4].clock().onEpochChange(2)
    spam[4].finish.fire()
    check:
      (await reply.wait(2.seconds)).isErr
      spam[4].generated == 1
      spam[4].reclaimCount == 0

  asyncTest "reply cancelled in its first dial refunds slot and proof":
    let (nodes, spam, _) = setupNodes(5, coverAt = 4)
    startAndDeferStop(nodes)
    let server = HoldingServer.new()
    defer:
      await server.close()
    # The SURB names the address its creator knows for the first hop.
    nodes[0].redirectHops(nodes[1 .. 3], server)
    let surb = nodes.replySurb()

    let reply = nodes[4].sendSurbReply(surb, ReplyPayload)
    checkUntilTimeout:
      server.connections.len == 1
    await reply.cancelAndWait()
    check:
      nodes[4].clock().forwardsClaimed == 0
      spam[4].reclaimed == @[@[1.byte]]

  asyncTest "reply with failed write keeps slot and proof":
    let (nodes, spam, _) = setupNodes(5, coverAt = 4)
    startAndDeferStop(nodes)
    let surb = nodes.replySurb()
    nodes[4].failWrites()

    check:
      (await nodes[4].sendSurbReply(surb, ReplyPayload).wait(2.seconds)).isErr
      nodes[4].clock().forwardsClaimed == 1
      spam[4].generated == 1
      spam[4].reclaimCount == 0

suite "Slot refund - message API lifecycle":
  asyncTeardown:
    checkTrackers()

  for scenario in [false, true]:
    let stopProtocol = scenario
    asyncTest "service send ends while queued and spends nothing, stop=" & $stopProtocol:
      let (nodes, spam, _) = setupNodes(5, coverAt = 0)
      startAndDeferStop(nodes)
      let ct = nodes[0].clock()
      let sending =
        nodes[0].send(MixDestination.exitNode(nodes[^1].peerId), TestCodec, @[1.byte])
      checkUntilTimeout:
        ct.queue.len == 1
      if stopProtocol:
        await nodes[0].stop()
        check (await sending.wait(2.seconds)).error == "send: mix protocol has stopped"
      else:
        await sending.cancelAndWait()
        check sending.cancelled
      check:
        ct.queue.len == 0
        ct.ticksClaimed == 0
        spam[0].generated == 0
        nodes[0].surbCredsLen == 0
        nodes[0].ongoingLocalSends.len == 0

  for scenario in [false, true]:
    let stopProtocol = scenario
    asyncTest "caller-owned SURB send ends in its hold and refunds slot and proof, stop=" &
      $stopProtocol:
      let (nodes, spam, delays) = setupNodes(5, coverAt = 0)
      startAndDeferStop(nodes)
      delays[0].delay = LongWait
      let ct = nodes[0].clock()
      var created = nodes[^1]
        .createSurb(MixDestination.exitNode(nodes[0].peerId))
        .expectMove("SURB")
      let sending = nodes[0].sendWithSurb(move(created.surb), @[1.byte])
      checkUntilTimeout:
        spam[0].generated == 1
      check ct.forwardsClaimed == 1
      if stopProtocol:
        await nodes[0].stop()
        check (await sending.wait(2.seconds)).error ==
          "sendWithSurb: mix protocol has stopped"
      else:
        await sending.cancelAndWait()
        check sending.cancelled
      check:
        ct.forwardsClaimed == 0
        spam[0].reclaimed == @[@[1.byte]]
        nodes[0].ongoingLocalSends.len == 0

  asyncTest "service send without cover traffic stopped in its hold reclaims its proof":
    let (nodes, spam, delays) = setupNodes(5)
    startAndDeferStop(nodes)
    delays[0].delay = LongWait
    let sending =
      nodes[0].send(MixDestination.exitNode(nodes[^1].peerId), TestCodec, @[1.byte])
    checkUntilTimeout:
      spam[0].generated == 1
    await nodes[0].stop()
    check:
      (await sending.wait(2.seconds)).error == "send: mix protocol has stopped"
      spam[0].reclaimed == @[@[1.byte]]
      nodes[0].ongoingLocalSends.len == 0

  asyncTest "caller-owned SURB send without cover traffic stopped in its hold reclaims its proof":
    let (nodes, spam, delays) = setupNodes(5)
    startAndDeferStop(nodes)
    delays[0].delay = LongWait
    var created =
      nodes[^1].createSurb(MixDestination.exitNode(nodes[0].peerId)).expectMove("SURB")
    let sending = nodes[0].sendWithSurb(move(created.surb), @[1.byte])
    checkUntilTimeout:
      spam[0].generated == 1
    await nodes[0].stop()
    check:
      (await sending.wait(2.seconds)).error == "sendWithSurb: mix protocol has stopped"
      spam[0].reclaimed == @[@[1.byte]]
      nodes[0].ongoingLocalSends.len == 0
