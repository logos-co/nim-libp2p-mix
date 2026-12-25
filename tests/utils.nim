# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, sequtils, strutils, tables]
import chronos, metrics, results, strformat
import
  libp2p/
    [protocols/ping, peerid, multiaddress, switch, builders, crypto/crypto, crypto/secp]
import libp2p/[connmanager, muxers/muxer, peeraddrpolicy, stream/connection]
import libp2p_mix
import libp2p_mix/mix_protocol
import libp2p_mix/spam_protection
import libp2p_mix/curve25519
import libp2p_mix/delay_strategy
import libp2p_mix/mix_metrics
import libp2p_mix/cover_traffic

import ./tools/crypto
import ./[mock_mix, spam_protection_impl]

proc createSwitch*(
    multiAddr: MultiAddress = MultiAddress.init("/ip4/0.0.0.0/tcp/0").tryGet(),
    libp2pPrivKey: Opt[SkPrivateKey] = Opt.none(SkPrivateKey),
): Switch =
  let privKey = PrivateKey(
    scheme: Secp256k1, skkey: libp2pPrivKey.valueOr(SkKeyPair.random(rng()).seckey)
  )
  return SwitchBuilder
    .new()
    .withRng(rng())
    .withPrivateKey(privKey)
    .withAddress(multiAddr)
    .withTcpTransport()
    .withMplex()
    .withNoise()
    .build()

proc passThroughProver*(): GenerateAndAppendProofProc =
  ## Returns each packet unchanged, with no proof appended.
  return proc(
      packet: seq[byte], epoch: uint64
  ): Future[Result[seq[byte], string]] {.async: (raises: [CancelledError]).} =
    return ok(packet)

template sumIt*(items: openArray, value: untyped): int =
  ## The sum of `value` over `items`, with each item bound to `it`.
  var total = 0
  for it {.inject.} in items:
    total += value
  total

privateAccess(PoissonRateCoverTraffic)

proc newManualClock*(
    T: typedesc[PoissonRateCoverTraffic],
    totalSlots: int = 100,
    queueLimit: int = 8,
    withSupply: bool = false,
    epoch: uint64 = 0,
): T =
  ## A clock of type `T` in `epoch` whose ticks are served by hand, and whose
  ## epochs change only when the test says so. Its tick mean of 100 weeks
  ## makes a tick of the background clock during a test vanishingly unlikely.
  ## Unless `withSupply`, it holds no loops and ticks build them on demand.
  let ct = T.new(
    rng = rng(),
    totalSlots = totalSlots,
    baseSlots = totalSlots,
    tickMean = 100.weeks,
    queueLimit = queueLimit,
  )
  if not withSupply:
    ct.supplyTarget = 0
  ct.useExternalEpochs()
  ct.setProofGenerator(passThroughProver())
  ct.onEpochChange(epoch)
  ct

proc newManualClock*(
    totalSlots: int = 100,
    queueLimit: int = 8,
    withSupply: bool = false,
    epoch: uint64 = 0,
): PoissonRateCoverTraffic =
  PoissonRateCoverTraffic.newManualClock(totalSlots, queueLimit, withSupply, epoch)

proc holdBuildGate*(
    ct: PoissonRateCoverTraffic, release: AsyncEvent
) {.async: (raises: [CancelledError]).} =
  ## Holds the build gate of `ct` until `release` fires. `withBuildGate` keeps
  ## the gate one `BuildYield` longer, so callers await this to know it is
  ## free.
  ct.withBuildGate:
    await release.wait()

proc setupMixNode[T: MixProtocol](
    mixNodeInfo: MixNodeInfo,
    switch: Switch,
    destReadBehavior: Opt[tuple[codec: string, callback: DestReadBehavior]],
    spamProtectionRateLimit: Opt[int],
    delayStrategy: Opt[DelayStrategy] = Opt.none(DelayStrategy),
    hopBackoff: Duration = DefaultHopBackoff,
    hopAddressPolicy: PeerAddressPolicy = defaultAddressPolicy,
    coverTraffic: Opt[CoverTraffic] = Opt.none(CoverTraffic),
    coverConf: Opt[CoverConf] = Opt.none(CoverConf),
): T =
  let spamProtection =
    if spamProtectionRateLimit.isSome():
      Opt.some(
        SpamProtection(newRateLimitSpamProtection(spamProtectionRateLimit.get()))
      )
    else:
      Opt.none(SpamProtection)
  if coverConf.isSome:
    # A ready membership with the rate limit, at 1 s epochs.
    let sp = spamProtection.get()
    sp.epochDuration = 1.seconds
    sp.setMembership(
      MixMembership(
        state: MixMembershipState.Ready,
        rateLimit: uint64(spamProtectionRateLimit.get()),
      )
    )
  let actualDelayStrategy = delayStrategy.valueOr:
    if spamProtectionRateLimit.isSome():
      DelayStrategy(SpamProtectionDelayStrategy.new(DefaultMeanDelay, rng()))
    else:
      DelayStrategy(NoSamplingDelayStrategy.new(rng()))

  let proto = T.new(
    mixNodeInfo,
    switch,
    spamProtection = spamProtection,
    delayStrategy = Opt.some(actualDelayStrategy),
    hopBackoff = hopBackoff,
    hopAddressPolicy = hopAddressPolicy,
    coverTraffic = coverTraffic,
    coverConf = coverConf,
  )

  if destReadBehavior.isSome():
    let (codec, callback) = destReadBehavior.get()
    proto.registerDestReadBehavior(codec, callback)

  switch.mount(proto)
  proto

proc setupMixNodes*(
    numNodes: int,
    destReadBehavior = Opt.none(tuple[codec: string, callback: DestReadBehavior]),
    spamProtectionRateLimit = Opt.none(int),
    delayStrategy = Opt.none(DelayStrategy),
    hopBackoff: Duration = DefaultHopBackoff,
    hopAddressPolicy: PeerAddressPolicy = defaultAddressPolicy,
    cover = Opt.none(CoverTraffic),
    coverAt = 0,
    coverConf = Opt.none(CoverConf),
): Future[seq[MixProtocol]] {.async.} =
  ## The node at `coverAt` runs `cover`, if set. With `coverConf`, every node
  ## has a ready membership with the rate limit `spamProtectionRateLimit`.
  var nodes: seq[MixProtocol] = @[]
  let nodeInfos = MixNodeInfo.generateRandomMany(numNodes, rng())
  for i, mixNodeInfo in nodeInfos:
    let switch =
      createSwitch(mixNodeInfo.multiAddr, Opt.some(mixNodeInfo.libp2pPrivKey))
    let coverTraffic =
      if i == coverAt:
        cover
      else:
        Opt.none(CoverTraffic)
    let mixNode = setupMixNode[MixProtocol](
      mixNodeInfo, switch, destReadBehavior, spamProtectionRateLimit, delayStrategy,
      hopBackoff, hopAddressPolicy, coverTraffic, coverConf,
    )
    mixNode.nodePool.add(nodeInfos.includeAllExcept(mixNodeInfo))
    nodes.add(mixNode)

  nodes

proc setupMixNodesWithMock*(
    numNodes: int,
    destReadBehavior = Opt.none(tuple[codec: string, callback: DestReadBehavior]),
    delayStrategy = Opt.none(DelayStrategy),
): Future[tuple[nodes: seq[MixProtocol], mock: MockMixProtocol]] {.async.} =
  ## Like setupMixNodes, but the first node is a MockMixProtocol.
  var nodes: seq[MixProtocol] = @[]

  let nodeInfos = MixNodeInfo.generateRandomMany(numNodes, rng())

  let mockMixNodeInfo = nodeInfos[0]
  let mockSwitch =
    createSwitch(mockMixNodeInfo.multiAddr, Opt.some(mockMixNodeInfo.libp2pPrivKey))

  let mock = setupMixNode[MockMixProtocol](
    mockMixNodeInfo, mockSwitch, destReadBehavior, Opt.none(int), delayStrategy
  )
  mock.nodePool.add(nodeInfos.includeAllExcept(mockMixNodeInfo))
  nodes.add(mock)

  for index in 1 ..< numNodes:
    let mixNodeInfo = nodeInfos[index]
    let switch =
      createSwitch(mixNodeInfo.multiAddr, Opt.some(mixNodeInfo.libp2pPrivKey))
    let mixNode = setupMixNode[MixProtocol](
      mixNodeInfo, switch, destReadBehavior, Opt.none(int), delayStrategy
    )
    mixNode.nodePool.add(nodeInfos.includeAllExcept(mixNodeInfo))
    nodes.add(mixNode)

  (nodes, mock)

proc setupDestNode*[T: LPProtocol](
    proto: T
): Future[tuple[switch: Switch, proto: T]] {.async.} =
  let switch = createSwitch()
  switch.mount(proto)
  await switch.start()
  return (switch, proto)

proc stopDestNode*(switch: Switch) {.async.} =
  await switch.stop()

proc toMixDestination*(switch: Switch): MixDestination =
  MixDestination.init(switch.peerInfo.peerId, switch.peerInfo.addrs[0])

proc toMixDestination*(node: MixProtocol): MixDestination =
  node.switch.toMixDestination()

proc sendToLast*(nodes: seq[MixProtocol]): Future[Result[Opt[SurbSession], string]] =
  ## A send without SURBs from the first node to the last.
  nodes[0].anonymizeLocalProtocolSend(
    newAsyncQueue[seq[byte]](),
    @[1.byte],
    "/test/1.0.0",
    nodes[^1].toMixDestination(),
    0,
  )

###

const NoReplyProtocolCodec = "/test/1.0.0"

type ReceivedMessage* = object
  connPeerId*: PeerId
  data*: seq[byte]

type NoReplyProtocol* = ref object of LPProtocol
  receivedMessages*: AsyncQueue[ReceivedMessage]

proc new*(T: typedesc[NoReplyProtocol]): NoReplyProtocol =
  let nrProto = NoReplyProtocol()
  nrProto.receivedMessages = newAsyncQueue[ReceivedMessage]()

  proc handler(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
    try:
      let buffer = await conn.readLp(1024)
      await nrProto.receivedMessages.put(
        ReceivedMessage(connPeerId: conn.peerId, data: buffer)
      )
    except LPStreamError:
      discard
    finally:
      await conn.close()

  nrProto.handler = handler
  nrProto.codec = NoReplyProtocolCodec
  nrProto

type SilentProtocol* = ref object of LPProtocol
  ## Reads one message then holds the stream open without answering, so the
  ## exit layer never gets a response to send back. Unlike NoReplyProtocol,
  ## which closes and therefore makes the exit reply with an empty payload.
  ##
  ## Call `release` before stopping the destination node, otherwise shutdown
  ## blocks on the parked handler.
  receivedMessages*: AsyncQueue[ReceivedMessage]
  hold: Future[void]

proc new*(T: typedesc[SilentProtocol], codec: string): SilentProtocol =
  let proto = SilentProtocol(
    receivedMessages: newAsyncQueue[ReceivedMessage](), hold: newFuture[void]()
  )

  proc handler(
      conn: Connection, protoId: string
  ) {.async: (raises: [CancelledError]).} =
    try:
      let buffer = await conn.readLp(1024)
      await proto.receivedMessages.put(
        ReceivedMessage(connPeerId: conn.peerId, data: buffer)
      )
      await proto.hold
    except CancelledError as e:
      raise e
    except CatchableError:
      discard
    finally:
      await conn.close()

  proto.handler = handler
  proto.codec = codec
  proto

proc release*(proto: SilentProtocol) =
  if not proto.hold.finished:
    proto.hold.complete()

const EchoCodec = "/echo/test/1.0.0"
const EchoMaxReadLen* = 1024

type EchoProtocol* = ref object of LPProtocol

proc new*(T: typedesc[EchoProtocol]): EchoProtocol =
  let echoProto = EchoProtocol()

  proc handler(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
    try:
      let request = await conn.readLp(EchoMaxReadLen)
      await conn.writeLp(request)
    except CancelledError as e:
      raise e
    except CatchableError as e:
      raiseAssert "Echo handler error: " & e.msg
    finally:
      await conn.close()

  echoProto.handler = handler
  echoProto.codec = EchoCodec
  echoProto

###

type FixedDelayStrategy* = ref object of DelayStrategy
  delay*: Delay

method generateForEntry*(self: FixedDelayStrategy): Delay =
  self.delay

method generateForIntermediate*(self: FixedDelayStrategy, encodedDelay: Delay): Delay =
  self.delay

type HoldingServer* = ref object
  ## A TCP server that accepts and never answers, so a dial to it stays in its
  ## handshake.
  server: StreamServer
  connections*: seq[StreamTransport]
  acceptor: Future[void]

proc new*(T: typedesc[HoldingServer]): T =
  let hold = T(server: createStreamServer(initTAddress("127.0.0.1:0")))
  proc acceptLoop() {.async.} =
    while true:
      hold.connections.add(await hold.server.accept())

  hold.acceptor = acceptLoop()
  hold

proc address*(hold: HoldingServer): MultiAddress =
  MultiAddress.init(hold.server.localAddress()).expect("address")

proc close*(hold: HoldingServer) {.async.} =
  await hold.acceptor.cancelAndWait()
  for connection in hold.connections:
    await connection.closeWait()
  await hold.server.closeWait()

proc errorCount*(role, reason: string): float64 =
  ## The count of `mix_messages_error` for `role` and `reason`. 0 before the
  ## label exists.
  try:
    mix_messages_error.value([role, reason])
  except KeyError:
    0.0

proc forwardedCount*(role: string): float64 =
  ## The count of `mix_messages_forwarded` for `role`. 0 before the label exists.
  try:
    mix_messages_forwarded.value([role])
  except KeyError:
    0.0

proc forwardClaimsRejected*(): float64 =
  ## The count of `mix_slot_claim_rejected` for forwards. 0 before the label
  ## exists.
  try:
    mix_slot_claim_rejected.value(["forward"])
  except KeyError:
    0.0

proc receivedCount*(role: string): float64 =
  ## The count of `mix_messages_recvd` for `role`. 0 before the label exists.
  try:
    mix_messages_recvd.value([role])
  except KeyError:
    0.0

proc replySurb*(nodes: seq[MixProtocol]): SURB =
  ## A SURB from the first node, for a reply from the last node, which is its
  ## exit.
  let exitPeerId = nodes[^1].switch.peerInfo.peerId
  nodes[0]
    .buildSurb(rng().generate(SURBIdentifier), exitPeerId, exitPeerId)
    .expect("SURB").surb

proc mixMetrics*(): seq[string] =
  ## Every `mix_` metric with its labels and value, to compare before and after
  ## an action that must change none.
  # `toText` takes the registry's lock.
  {.cast(gcsafe).}:
    defaultRegistry.toText().splitLines().filterIt(it.startsWith("mix_"))

proc outgoingMixStreams*(switch: Switch): seq[Connection] =
  ## List the open outgoing mix streams of a switch.
  var streams: seq[Connection]
  for _, muxers in switch.connManager.getConnections():
    for mux in muxers:
      for stream in mux.getStreams():
        if stream.dir == Direction.Out and stream.protocol == MixProtocolID and
            not stream.closed:
          streams.add(stream)
  streams

proc readUntilEnd*(conn: Connection) {.async: (raises: [CancelledError]).} =
  ## Reads `conn` until it ends, as MixProtocol does for a hop stream that it
  ## dials. Without a read, libp2p 2.5 leaves the protocol acknowledgement on
  ## the stream, and the mplex connection then does not see its peer stop.
  var buf: array[64, byte]
  try:
    while not conn.atEof:
      discard await conn.readOnce(addr buf[0], buf.len)
  except LPStreamEOFError:
    # The base of the reset, closed, remote closed and connection down errors,
    # which all mean that the stream has ended.
    return
  except LPStreamError as exc:
    raiseAssert "reading a hop stream failed: " & exc.msg

proc mockSendPacket*(
    sentPackets: ref seq[seq[byte]], outcome: SendOutcome = Sent
): SendPacketProc =
  ## Records each proved packet it sends, and reports `outcome`.
  return proc(
      ready: ReadyPacket, proved: seq[byte]
  ): Future[SendOutcome] {.async: (raises: [CancelledError]).} =
    if outcome == Sent:
      sentPackets[].add(proved)
    return outcome
