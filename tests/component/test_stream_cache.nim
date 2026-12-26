# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, sequtils, tables]
import chronos, results
import libp2p/[protocols/protocol, switch, peerid, multiaddress]
import libp2p_mix
import libp2p_mix/poisson_cover_traffic {.all.}
import libp2p_mix/[mix_protocol, mix_node, delay_strategy, spam_protection, sphinx]
import ../tools/[lifecycle, unittest, crypto]
import ../[utils, spam_protection_impl]

privateAccess(MixProtocol)
privateAccess(PoissonRateCoverTraffic)
privateAccess(SlotPool)

const ReplyParams = MixParameters(expectReply: Opt.some(true), numSurbs: Opt.some(1'u8))

proc halfOpenHandler(release: AsyncEvent): LPProtoHandler =
  ## Reads each stream to its end but keeps its own side open until `release`
  ## fires.
  return proc(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
    try:
      await conn.readUntilEnd()
      await release.wait()
    finally:
      await conn.close()

proc exchange(
    sender: MixProtocol, destination: MixDestination, codec: string, value: byte
) {.async.} =
  let conn = sender.toConnection(destination, codec, ReplyParams).expect("connection")
  defer:
    await conn.close()
  await conn.writeLp(@[value]).wait(5.seconds)
  let reply = await conn.readLp(1024).wait(5.seconds)
  check reply == @[value]

proc newMountedNode(
    spamProtection = Opt.none(SpamProtection), coverTraffic = Opt.none(CoverTraffic)
): MixProtocol =
  ## A mounted node that is not started, with `spamProtection` and
  ## `coverTraffic`.
  let info = MixNodeInfo.generateRandom(0, rng())
  let node = MixProtocol.new(
    info,
    createSwitch(info.multiAddr, Opt.some(info.libp2pPrivKey)),
    spamProtection = spamProtection,
    delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
    coverTraffic = coverTraffic,
  )
  node.switch.mount(node)
  node

proc sendIntoDial(
    node: MixProtocol, hold: HoldingServer
): Future[Result[Opt[SurbSession], string]] =
  ## A send from `node` whose first dial stays open: every pool member has the
  ## address of `hold`, so the first hop of any path keeps the send in its dial.
  for member in MixNodeInfo.generateRandomMany(3, rng()):
    var hop = member.toMixPubInfo()
    hop.multiAddr = hold.address()
    node.nodePool.add(hop)
  let destination = MixNodeInfo.generateRandom(0, rng())
  node.anonymizeLocalProtocolSend(
    newAsyncQueue[seq[byte]](),
    @[1.byte],
    "/test/1.0.0",
    MixDestination.init(destination.peerId, destination.multiAddr),
    0,
  )

suite "Hop stream cache":
  asyncTeardown:
    checkTrackers()

  asyncTest "concurrent requests and retries reuse one cached stream per peer":
    let echoProto = EchoProtocol.new()
    let nodes = await setupMixNodes(
      5, destReadBehavior = Opt.some((codec: echoProto.codec, callback: readLp(1024)))
    )
    nodes[^1].switch.mount(echoProto)
    startAndDeferStop(nodes)
    let sender = nodes[0]
    let destination = nodes[^1].toMixDestination()
    for round in 0 .. 1:
      var pending: seq[Future[void]]
      for i in 0 ..< 8:
        pending.add(exchange(sender, destination, echoProto.codec, i.byte))
      await allFutures(pending)
      for request in pending:
        await request
      let streams = outgoingMixStreams(sender.switch)
      check streams.len > 0
      # One cached stream for each peer. A second stream to the same peer is
      # the duplicate that this test exists to catch.
      check streams.mapIt(it.peerId).deduplicate().len == streams.len
      if round == 0:
        # Close the cached streams and keep the cache entries, as a peer reset does.
        await allFutures(streams.mapIt(it.close()))

  asyncTest "protocol stop fails a cover send that waits on a dial and refuses a new dial":
    let nodes = await setupMixNodes(1)
    startAndDeferStop(nodes)

    let hold = HoldingServer.new()
    defer:
      await hold.close()

    let hopPeerId = PeerId.random(rng()).expect("peer id")
    let hopAddr = hold.address()
    let errorsBefore = errorCount("Cover", "SEND_FAILED")
    let sending = nodes[0].sendCoverPacket(hopPeerId, hopAddr, @[1.byte])
    checkUntilTimeout:
      hold.connections.len == 1
    check not sending.finished

    # The stop cancels the dial. The send fails, and the counters record no
    # failure of the hop.
    await nodes[0].stop()
    let stopped = await sending.wait(2.seconds)
    check:
      stopped.isErr
      errorCount("Cover", "SEND_FAILED") == errorsBefore
    # A send that the stop refuses counts nothing either.
    let refused = await nodes[0].sendCoverPacket(hopPeerId, hopAddr, @[1.byte])
    check:
      refused.isErr
      errorCount("Cover", "SEND_FAILED") == errorsBefore
      hold.connections.len == 1

  asyncTest "protocol restart dials again":
    let nodes = await setupMixNodes(1)
    startAndDeferStop(nodes)
    let hold = HoldingServer.new()
    defer:
      await hold.close()

    await nodes[0].stop()
    await nodes[0].start()
    let sending = nodes[0].sendCoverPacket(
      PeerId.random(rng()).expect("peer id"), hold.address(), @[1.byte]
    )
    checkUntilTimeout:
      hold.connections.len == 1
    await sending.cancelAndWait()

  asyncTest "protocol stop closes the cached hop streams":
    let echoProto = EchoProtocol.new()
    let nodes = await setupMixNodes(
      5, destReadBehavior = Opt.some((codec: echoProto.codec, callback: readLp(1024)))
    )
    nodes[^1].switch.mount(echoProto)
    startAndDeferStop(nodes)
    let sender = nodes[0]

    await exchange(sender, nodes[^1].toMixDestination(), echoProto.codec, 7)
    check outgoingMixStreams(sender.switch).len > 0
    let readers = toSeq(sender.hopReaders.values)
    check readers.len > 0
    await sender.stop()
    check:
      outgoingMixStreams(sender.switch).len == 0
      # The next hop closes its side after this node's close, so each reader
      # ends by itself rather than being cancelled.
      readers.allIt(it.completed())
      sender.hopReaders.len == 0

  asyncTest "an evicted hop stream whose next hop stays open loses its reader":
    let nodes = await setupMixNodes(2)
    let release = newAsyncEvent()
    nodes[1].handler = halfOpenHandler(release)
    startAndDeferStop(nodes)
    defer:
      release.fire()
    let sender = nodes[0]
    sender.hopDrainTimeout = 100.milliseconds
    let hopPeerId = nodes[1].switch.peerInfo.peerId
    let hopAddr = nodes[1].switch.peerInfo.addrs[0]

    check (await sender.sendCoverPacket(hopPeerId, hopAddr, @[1.byte])).isOk
    let stream = sender.connPool[hopPeerId]
    let reader = sender.hopReaders[stream]
    # A closed stream fails the next write to it, and the failed write evicts it.
    await stream.close()

    check (await sender.sendCoverPacket(hopPeerId, hopAddr, @[2.byte])).isOk
    check:
      sender.connPool[hopPeerId] != stream
      reader.cancelled()

  asyncTest "protocol stop fails a send that waits on a dial and reclaims its proof":
    let spam = newReclaimCountingSpamProtection()
    let node = newMountedNode(spamProtection = Opt.some(SpamProtection(spam)))
    startAndDeferStop(@[node])
    let hold = HoldingServer.new()
    defer:
      await hold.close()

    let errorsBefore = errorCount("Entry", "SEND_FAILED")
    let sending = node.sendIntoDial(hold)
    checkUntilTimeout:
      hold.connections.len == 1

    # A dial that the stop ended is not a failure of the hop, and the packet
    # never left this node.
    await node.stop()
    let stopped = await sending.wait(2.seconds)
    check:
      stopped.isErr
      errorCount("Entry", "SEND_FAILED") == errorsBefore
      spam.reclaimCount == 1

  asyncTest "protocol stop fails a tick send that waits on a dial":
    let cover = newManualClock(totalSlots = 4 * PathLength, epoch = 1)
    let node = newMountedNode(coverTraffic = Opt.some(CoverTraffic(cover)))
    startAndDeferStop(@[node])
    let hold = HoldingServer.new()
    defer:
      await hold.close()

    let sending = node.sendIntoDial(hold)
    checkUntilTimeout:
      cover.queue.len == 1
    await cover.serveTick()
    checkUntilTimeout:
      hold.connections.len == 1

    await node.stop()
    let stopped = await sending.wait(2.seconds)
    check:
      stopped.isErr
      stopped.error == "anonymizeLocalProtocolSend: mix protocol has stopped"
      cover.slotPool.availableSlots(Tick) == cover.slotPool.originationShare - 1
