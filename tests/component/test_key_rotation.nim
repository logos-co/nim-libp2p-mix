# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, tables]
import chronos, results, sequtils
import libp2p/[protocols/ping, switch]
import libp2p_mix
import libp2p_mix/poisson_cover_traffic {.all.}
import libp2p_mix/[curve25519, delay_strategy, key_rotation, mix_protocol, surb_store]

import ../tools/[lifecycle, unittest, crypto]
import ../utils

proc setupKeyRotationNodes(
    numNodes: int,
    destReadBehavior = Opt.none(tuple[codec: string, callback: DestReadBehavior]),
    config = KeyRotationConfig.init().expect("default config"),
    senderSurbStore: SurbStore = nil,
    senderCover = Opt.none(CoverTraffic),
    sender = MixProtocol(),
): tuple[nodes: seq[MixProtocol], rings: seq[MixKeyRing], infos: seq[MixPubInfo]] =
  ## Nodes that each rotate their mix key. Each pool holds the first key of every
  ## other node. The first node is `sender`, with senderSurbStore and senderCover.
  var
    nodes: seq[MixProtocol]
    rings: seq[MixKeyRing]
    infos: seq[MixPubInfo]
  for mixNodeInfo in MixNodeInfo.generateRandomMany(numNodes, rng()):
    let ring = MixKeyRing.new(config, rng(), replayTableCapacity = 1024)
    ring.update()
    var info = mixNodeInfo.toMixPubInfo()
    info.mixPubKey = ring.currentPublicKey().expect("current key")

    let switch =
      createSwitch(mixNodeInfo.multiAddr, Opt.some(mixNodeInfo.libp2pPrivKey))
    let node =
      if nodes.len == 0:
        sender
      else:
        MixProtocol()
    node.init(
      mixNodeInfo,
      switch,
      delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
      surbStore = (if nodes.len == 0: senderSurbStore else: nil),
      keyRing = Opt.some(ring),
      coverTraffic = (if nodes.len == 0: senderCover
      else: Opt.none(CoverTraffic)),
    )
    if destReadBehavior.isSome():
      let (codec, callback) = destReadBehavior.get()
      node.registerDestReadBehavior(codec, callback)
    switch.mount(node)
    nodes.add(node)
    rings.add(ring)
    infos.add(info)

  for index, node in nodes:
    node.nodePool.add(infos.filterIt(it.peerId != infos[index].peerId))
  (nodes, rings, infos)

proc obtainAgain(nodes: seq[MixProtocol], infos: seq[MixPubInfo]) =
  ## Each pool obtains the same records again, as from a cache that still serves
  ## them, which restarts their age.
  for index, node in nodes:
    node.nodePool.add(infos.filterIt(it.peerId != infos[index].peerId))

proc fastRotationConfig(): KeyRotationConfig =
  KeyRotationConfig
    .init(
      rotationInterval = 1.seconds,
      graceWindow = 2.seconds,
      replacedRecordLifetime = ZeroDuration,
      maxTransit = 100.milliseconds,
    )
    .expect("fast rotation config")

proc firstKeys(rings: seq[MixKeyRing]): seq[Opt[FieldElement]] =
  rings.mapIt(it.currentPublicKey())

proc allRotated(rings: seq[MixKeyRing], first: seq[Opt[FieldElement]]): bool =
  for i, ring in rings:
    if ring.currentPublicKey() == first[i]:
      return false
  true

type AgingSurbMix = ref object of MixProtocol
  ## Its first SURB's return path has a record that grows too old at `staleAt`.
  staleAt: Moment
  surbsBuilt: int

method buildSurb(
    mix: AgingSurbMix, id: SURBIdentifier, destPeerId: PeerId, exitPeerId: PeerId
): Result[SurbBuild, string] {.gcsafe, raises: [].} =
  var built = ?procCall MixProtocol(mix).buildSurb(id, destPeerId, exitPeerId)
  if mix.surbsBuilt == 0:
    built.dispatchBefore = Opt.some(mix.staleAt)
  inc mix.surbsBuilt
  ok(move(built))

privateAccess(SurbStore)
privateAccess(PoissonRateCoverTraffic)
privateAccess(Origination)

suite "Mix Protocol - Key Rotation":
  asyncTeardown:
    checkTrackers()

  asyncTest "the local record carries the ring's current key":
    let (nodes, rings, _) = setupKeyRotationNodes(1, config = fastRotationConfig())
    let first = rings[0].currentPublicKey().expect("first key")
    check nodes[0].localMixPubInfo().expect("local mix info").mixPubKey == first
    startAndDeferStop(nodes)

    checkUntilTimeout:
      rings[0].currentPublicKey() != Opt.some(first)
    check nodes[0].localMixPubInfo().expect("local mix info").mixPubKey ==
      rings[0].currentPublicKey().expect("current key")

  test "keyRotationEnabled reports the configured ring before startup":
    let info = MixNodeInfo.generateRandom(4300, rng())
    let switch = createSwitch(info.multiAddr, Opt.some(info.libp2pPrivKey))
    let ring =
      MixKeyRing.new(KeyRotationConfig.init().get(), rng(), replayTableCapacity = 16)
    let withoutRing = MixProtocol.new(info, switch)
    let withRing = MixProtocol.new(info, switch, keyRing = Opt.some(ring))
    check:
      not libp2p_mix.keyRotationEnabled(withoutRing)
      withRing.keyRotationEnabled

  test "the local record is unavailable while the ring holds no key":
    let mixNodeInfo = MixNodeInfo.generateRandom(4300, rng())
    let node = MixProtocol.new(
      mixNodeInfo,
      createSwitch(mixNodeInfo.multiAddr, Opt.some(mixNodeInfo.libp2pPrivKey)),
      keyRing = Opt.some(
        MixKeyRing.new(
          KeyRotationConfig.init().expect("default config"),
          rng(),
          replayTableCapacity = 16,
        )
      ),
    )
    check node.localMixPubInfo().isErr

  asyncTest "a message reaches its destination through rotating nodes":
    let (nodes, _, _) = setupKeyRotationNodes(10)
    startAndDeferStop(nodes)

    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)

    let conn = nodes[0].toConnection(destNode.toMixDestination(), nrProto.codec).expect(
        "could not build connection"
      )
    let data = @[1.byte, 2, 3, 4, 5]
    await conn.writeLp(data)
    await conn.close()

    let receivedMsg = await nrProto.receivedMessages.get().wait(2.seconds)
    check receivedMsg.data == data

  asyncTest "a reply returns through a SURB to a rotating sender":
    let (nodes, _, _) = setupKeyRotationNodes(
      10, destReadBehavior = Opt.some((codec: PingCodec, callback: readExactly(32)))
    )
    startAndDeferStop(nodes)

    let (destNode, pingProto) = await setupDestNode(Ping.new(rng = rng()))
    defer:
      await stopDestNode(destNode)

    let conn = nodes[0]
      .toConnection(
        destNode.toMixDestination(),
        pingProto.codec,
        MixParameters(expectReply: Opt.some(true), numSurbs: Opt.some(byte(1))),
      )
      .expect("could not build connection")

    let response = await pingProto.ping(conn)
    await conn.close()

    check response != 0.seconds

  asyncTest "a packet built for an old key is delivered in the grace window":
    let (nodes, rings, infos) = setupKeyRotationNodes(10, config = fastRotationConfig())
    let first = rings.firstKeys()
    startAndDeferStop(nodes)

    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)

    # Every pool still holds the first keys, which the hops accept only in their
    # grace windows once they rotate.
    checkUntilTimeout:
      rings.allRotated(first)
    nodes.obtainAgain(infos)

    let conn = nodes[0].toConnection(destNode.toMixDestination(), nrProto.codec).expect(
        "could not build connection"
      )
    let data = @[1.byte, 2, 3, 4, 5]
    await conn.writeLp(data)
    await conn.close()

    let receivedMsg = await nrProto.receivedMessages.get().wait(2.seconds)
    check receivedMsg.data == data

  asyncTest "a packet built for a destroyed key is dropped":
    let (nodes, rings, infos) = setupKeyRotationNodes(10, config = fastRotationConfig())
    let firstKeys = rings.mapIt(it.candidates()[0])
    startAndDeferStop(nodes)

    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)

    # Every pool still holds the first keys, which the hops have destroyed, as
    # from a cache that serves them beyond the bound the config assumes.
    checkUntilTimeout:
      firstKeys.allIt(it.isDestroyed)
    nodes.obtainAgain(infos)

    let conn = nodes[0].toConnection(destNode.toMixDestination(), nrProto.codec).expect(
        "could not build connection"
      )
    await conn.writeLp(@[1.byte, 2, 3, 4, 5])
    await conn.close()

    # A dropped packet gives no signal, so wait a bounded time for one that must
    # not arrive.
    check not await nrProto.receivedMessages.get().withTimeout(1.seconds)

  asyncTest "a node whose record is older than the rotation interval is left off paths":
    let (nodes, _, infos) = setupKeyRotationNodes(10, config = fastRotationConfig())
    startAndDeferStop(nodes)

    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)

    checkUntilTimeout:
      nodes[0].nodePool.len == 0

    let stale = nodes[0].toConnection(destNode.toMixDestination(), nrProto.codec).expect(
        "could not build connection"
      )
    expect LPStreamError:
      await stale.writeLp(@[1.byte])
    await stale.close()

    nodes.obtainAgain(infos)
    let conn = nodes[0].toConnection(destNode.toMixDestination(), nrProto.codec).expect(
        "could not build connection"
      )
    let data = @[1.byte, 2, 3, 4, 5]
    await conn.writeLp(data)
    await conn.close()

    let receivedMsg = await nrProto.receivedMessages.get().wait(2.seconds)
    check receivedMsg.data == data

  asyncTest "SURB credentials expire G - D after obtaining the records the SURB uses":
    let config = fastRotationConfig()
    let store = SurbStore.new(autoStart = false)
    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)

    let beforeSetup = Moment.now()
    let (nodes, _, _) = setupKeyRotationNodes(
      10,
      destReadBehavior = Opt.some((codec: nrProto.codec, callback: readLp(1024))),
      config = config,
      senderSurbStore = store,
    )
    let afterSetup = Moment.now()
    startAndDeferStop(nodes)

    let conn = nodes[0]
      .toConnection(
        destNode.toMixDestination(),
        nrProto.codec,
        MixParameters(expectReply: Opt.some(true), numSurbs: Opt.some(byte(1))),
      )
      .expect("could not build connection")
    defer:
      await conn.close()
    await conn.writeLp(@[1.byte])

    # The pools obtained every record during setup. G - D is U + (G - U - D).
    let untilExpiry = config.rotationInterval + config.surbLifetime
    check:
      store.len == 1
      store.purgeExpired(beforeSetup + untilExpiry - 1.milliseconds) == 0
      store.purgeExpired(afterSetup + untilExpiry) == 1

  asyncTest "a queued send whose records grow too old is rebuilt with new SURBs":
    let config = fastRotationConfig()
    # 100 slots give a proof allowance of 100 ms, so the queued send stays
    # ready for most of the 1 s rotation interval.
    let ct = newManualClock(epoch = 1)
    let store = SurbStore.new(autoStart = false)
    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)
    let obtainedAt = Moment.now()
    let (nodes, _, infos) = setupKeyRotationNodes(
      10,
      destReadBehavior = Opt.some((codec: nrProto.codec, callback: readLp(1024))),
      config = config,
      senderSurbStore = store,
      senderCover = Opt.some(CoverTraffic(ct)),
    )
    startAndDeferStop(nodes)

    let conn = nodes[0]
      .toConnection(
        destNode.toMixDestination(),
        nrProto.codec,
        MixParameters(expectReply: Opt.some(true), numSurbs: Opt.some(byte(1))),
      )
      .expect("could not build connection")
    let writing = conn.writeLp(@[1.byte])
    checkUntilTimeout:
      ct.queue.len == 1
    check store.len == 1
    var firstSurb: SURBIdentifier
    for id in store.creds.keys:
      firstSurb = id

    # The pools obtain the records again half a rotation interval after they
    # first did, so the rebuild, which comes shortly before the first records
    # grow too old, finds records half an interval younger. It replaces the
    # SURB and releases the first one's credentials.
    # A setup slower than that leaves the rebuild no records young enough.
    require Moment.now() < obtainedAt + config.rotationInterval - 100.milliseconds
    let halfway = obtainedAt + config.rotationInterval div 2 - Moment.now()
    if halfway > ZeroDuration:
      await sleepAsync(halfway)
    nodes.obtainAgain(infos)
    checkUntilTimeout:
      store.len == 1 and firstSurb notin store.creds
    await ct.serveTick()
    await writing.wait(2.seconds)
    # The connection holds the rebuilt session, so closing it releases the
    # SURB that went out.
    await conn.close()
    check store.len == 0

  asyncTest "a queued send is rebuilt when only a SURB's return-path record grows too old":
    # The default rotation interval keeps the forward-path records current for
    # far longer than the test.
    let ct = newManualClock(epoch = 1)
    let store = SurbStore.new(autoStart = false)
    let sender = AgingSurbMix(staleAt: Moment.now() + 1.seconds)
    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)
    let (nodes, _, _) = setupKeyRotationNodes(
      10,
      destReadBehavior = Opt.some((codec: nrProto.codec, callback: readLp(1024))),
      senderSurbStore = store,
      senderCover = Opt.some(CoverTraffic(ct)),
      sender = sender,
    )
    startAndDeferStop(nodes)

    let conn = sender
      .toConnection(
        destNode.toMixDestination(),
        nrProto.codec,
        MixParameters(expectReply: Opt.some(true), numSurbs: Opt.some(byte(1))),
      )
      .expect("could not build connection")
    let writing = conn.writeLp(@[1.byte])
    checkUntilTimeout:
      sender.surbsBuilt == 2
      ct.queue.len == 1
    # The rebuild released the first SURB's credentials.
    check store.len == 1
    await ct.serveTick()
    await writing.wait(2.seconds)
    # The rebuilt packet still carries the message.
    check (await nrProto.receivedMessages.get().wait(2.seconds)).data == @[1.byte]
    await conn.close()

  asyncTest "a queued send without SURBs becomes too old with its path's records":
    let ct = newManualClock(epoch = 1)
    let (nodes, _, _) =
      setupKeyRotationNodes(10, senderCover = Opt.some(CoverTraffic(ct)))
    startAndDeferStop(nodes)

    let sending = nodes.sendToLast()
    checkUntilTimeout:
      ct.queue.len == 1
    check ct.queue[0].ready.recordsStaleAt.isSome
    await ct.serveTick()
    check (await sending.wait(2.seconds)).isOk

  asyncTest "a cover packet records when its oldest record becomes too old":
    let (nodes, _, _) = setupKeyRotationNodes(10)
    startAndDeferStop(nodes)

    let built = (await nodes[0].buildCoverPacket()).expect("cover packet")
    check:
      built.recordsStaleAt.isSome
      built.recordsStaleAt.get() <=
        nodes[0].nodePool.staleAt(built.firstHopPeerId).expect("first hop stale at")

  asyncTest "the plug-in SURB API exposes dispatch, holding and credential bounds":
    let config = fastRotationConfig()
    let (nodes, _, _) = setupKeyRotationNodes(5, config = config)
    startAndDeferStop(nodes)
    var built = nodes[0]
      .createSurb(MixDestination.exitNode(nodes[4].switch.peerInfo.peerId))
      .expectMove("plug-in SURB")
    defer:
      built.credential.wipe()
    check:
      built.dispatchBefore.isSome
      built.replyHoldTime == Opt.some(config.surbHoldTime)
      built.credentialsExpireAt ==
        Opt.some(built.dispatchBefore.get() + config.surbLifetime)
      built.credential.identifier != default(SURBIdentifier)
