# SPDX-License-Identifier: Apache-2.0 OR MIT
{.used.}

import std/[importutils, strutils]
import chronos, results
import libp2p/switch
import libp2p/stream/connection
import libp2p_mix
import libp2p_mix/poisson_cover_traffic {.all.}
import libp2p_mix/[mix_protocol, spam_protection, delay_strategy, sphinx]
import libp2p_mix/surb_store
import ../utils
import ../tools/[unittest, lifecycle, crypto]

privateAccess(SlotPool)

type AsyncProofs = ref object of SpamProtection
  generated, verified: int
  unavailable, blocked, pending, cancelled: bool
  proofGate: AsyncEvent
  tickEpochs: seq[uint64]

method generateProofAsync(
    sp: AsyncProofs, packet: seq[byte]
): Future[Result[ProofResult, string]] {.async: (raises: [CancelledError]).} =
  if not sp.proofGate.isNil:
    sp.pending = true
    try:
      await sp.proofGate.wait()
    except CancelledError as exc:
      sp.cancelled = true
      raise exc
    finally:
      sp.pending = false
  elif sp.blocked:
    sp.pending = true
    try:
      await sleepAsync(1.minutes)
    except CancelledError as exc:
      sp.cancelled = true
      raise exc
    finally:
      sp.pending = false
  await sleepAsync(5.milliseconds)
  if sp.unavailable:
    return err("backend unavailable")
  inc sp.generated
  return ok(ProofResult(proof: @[packet[0]]))

method generateProofAsync(
    sp: AsyncProofs, packet: seq[byte], epoch: uint64
): Future[Result[ProofResult, string]] {.async: (raises: [CancelledError]).} =
  sp.tickEpochs.add(epoch)
  return await sp.generateProofAsync(packet)

method verifyProofAsync(
    sp: AsyncProofs, proof, packet: seq[byte]
): Future[Result[bool, string]] {.async: (raises: [CancelledError]).} =
  await sleepAsync(5.milliseconds)
  inc sp.verified
  return ok(proof == @[packet[0]])

const ReplyCodec = "/mix/test/reply/1.0.0"

const ReplyParams = MixParameters(expectReply: Opt.some(true), numSurbs: Opt.some(1'u8))

proc setupSender(
    provider: AsyncProofs, surbStore: SurbStore = nil
): tuple[nodes: seq[MixProtocol], destination: MixDestination] =
  ## Builds five nodes that are not started. The first node is the sender, with
  ## `provider` and `surbStore`. A blocked `provider` holds a send in
  ## `sendPacket`, after the send registered its reply credentials.
  let infos = MixNodeInfo.generateRandomMany(5, rng())
  var nodes: seq[MixProtocol]
  for i, info in infos:
    let sw = createSwitch(info.multiAddr, Opt.some(info.libp2pPrivKey))
    let proofs =
      if i == 0:
        provider
      else:
        AsyncProofs(proofSize: 1)
    let node = MixProtocol.new(
      info,
      sw,
      spamProtection = Opt.some(SpamProtection(proofs)),
      delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
      surbStore = (if i == 0: surbStore else: nil),
    )
    node.nodePool.add(infos.includeAllExcept(info))
    sw.mount(node)
    nodes.add(node)
  nodes[0].registerDestReadBehavior(ReplyCodec, readLp(32))
  (nodes, MixDestination.exitNode(infos[4].peerId))

proc outcome(write: Future[void]): Future[string] {.async.} =
  ## How `write` ends: an empty string, or the name and the message of its
  ## error. `join` does not cancel `write`, so a write that nothing ends gives
  ## "pending".
  if not await write.join().withTimeout(2.seconds):
    return "pending"
  if write.cancelled:
    return "cancelled"
  if write.failed:
    return $write.error.name & ": " & write.error.msg
  ""

proc newTickNode(
    provider: AsyncProofs, ct: PoissonRateCoverTraffic, sent: ref seq[seq[byte]]
): MixProtocol =
  ## A node whose ticks `ct` serves and `provider` proves. Their packets go to
  ## `sent` instead of the network.
  let infos = MixNodeInfo.generateRandomMany(3, rng())
  let node = MixProtocol.new(
    infos[0],
    createSwitch(infos[0].multiAddr, Opt.some(infos[0].libp2pPrivKey)),
    spamProtection = Opt.some(SpamProtection(provider)),
    delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
    coverTraffic = Opt.some(CoverTraffic(ct)),
  )
  node.nodePool.add(infos.includeAllExcept(infos[0]))
  ct.setPacketSender(mockSendPacket(sent))
  node

suite "Asynchronous proof provider":
  asyncTeardown:
    checkTrackers()

  asyncTest "a tick proved after its epoch ended is sent and spends no slot of the next":
    let provider = AsyncProofs(proofSize: 1, proofGate: newAsyncEvent())
    let ct = newManualClock(totalSlots = 2 * PathLength, epoch = 7)
    let sent = new seq[seq[byte]]
    discard newTickNode(provider, ct, sent)
    await ct.start()
    defer:
      await ct.stop()

    # The tick's claim counts against the share of the epoch it was made in,
    # even when its proof completes in the next one, so the new epoch's share
    # is untouched.
    let tick = ct.serveTick()
    checkUntilTimeout:
      provider.pending
    check ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare - 1
    ct.onEpochChange(8)
    provider.proofGate.fire()
    await tick.wait(2.seconds)
    check:
      sent[].len == 1
      ct.slotPool.availableSlots(Tick) == ct.slotPool.originationShare

  asyncTest "a tick whose loop build outlasts its epoch is proved for the epoch of its slot":
    let provider = AsyncProofs(proofSize: 1)
    let ct = newManualClock(totalSlots = 2 * PathLength, epoch = 7)
    let sent = new seq[seq[byte]]
    let node = newTickNode(provider, ct, sent)
    let releaseBuild = newAsyncEvent()
    ct.setLoopBuilder(
      proc(): Future[Result[ReadyPacket, string]] {.async: (raises: [CancelledError]).} =
        await releaseBuild.wait()
        return await node.buildLoopPacket()
    )
    await ct.start()
    defer:
      await ct.stop()

    let tick = ct.serveTick()
    ct.onEpochChange(8)
    releaseBuild.fire()
    await tick.wait(2.seconds)
    check:
      provider.tickEpochs == @[7'u64]
      sent[].len == 1

  asyncTest "a tick before the first epoch announcement leaves the epoch to the provider":
    let provider = AsyncProofs(proofSize: 1)
    let ct = newManualClock(totalSlots = 2 * PathLength)
    let sent = new seq[seq[byte]]
    discard newTickNode(provider, ct, sent)
    await ct.start()
    defer:
      await ct.stop()

    await ct.serveTick()
    check:
      provider.tickEpochs.len == 0
      provider.generated == 1
      sent[].len == 1

  asyncTest "a tick proves its packet through the spam protection":
    let provider = AsyncProofs(proofSize: 1)
    let ct = newManualClock(totalSlots = 2 * PathLength, epoch = 7)
    let sent = new seq[seq[byte]]
    discard newTickNode(provider, ct, sent)
    await ct.start()
    defer:
      await ct.stop()

    await ct.serveTick()

    check:
      provider.generated == 1
      sent[].len == 1
    let (packet, proof) =
      extractProofFromPacket(sent[][0], SpamProtection(provider)).expect("proof")
    check proof == @[packet[0]]

  asyncTest "a loop build spends no proof, each hop proves, and a failed or cancelled proof ends the send":
    let infos = MixNodeInfo.generateRandomMany(5, rng())
    var nodes: seq[MixProtocol]
    var providers: seq[AsyncProofs]
    for info in infos:
      let sw = createSwitch(info.multiAddr, Opt.some(info.libp2pPrivKey))
      let provider = AsyncProofs(proofSize: 1)
      let node = MixProtocol.new(
        info,
        sw,
        spamProtection = Opt.some(SpamProtection(provider)),
        delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
      )
      for other in infos:
        if other.peerId != info.peerId:
          node.nodePool.add(other.toMixPubInfo())
      sw.mount(node)
      nodes.add(node)
      providers.add(provider)
    startAndDeferStop(nodes)
    let cover = (await nodes[0].buildLoopPacket()).expect("loop packet")
    check providers[0].generated == 0
    check (
      await nodes[0].sendCoverPacket(
        cover.firstHopPeerId, cover.firstHopAddr, cover.packet
      )
    ).isOk
    # The loop's last hop, the sender, verifies the last of the three per-hop
    # proofs once the loop comes back.
    checkUntilTimeout:
      providers.sumIt(it.verified) == 3
    check:
      providers.sumIt(it.generated) == 3
      providers[0].verified == 1
    providers[0].unavailable = true
    let next = (await nodes[0].buildLoopPacket()).expect("loop packet")
    check (
      await nodes[0].sendCoverPacket(
        next.firstHopPeerId, next.firstHopAddr, next.packet
      )
    ).isErr
    check providers[0].generated == 1

    providers[0].unavailable = false
    providers[0].blocked = true
    let conn = nodes[0]
      .toConnection(MixDestination.exitNode(infos[4].peerId), "/mix/test/cancel/1.0.0")
      .tryGet()
    defer:
      await conn.close()
    let sending = conn.writeLp(@[1.byte, 2, 3])
    checkUntilTimeout:
      providers[0].pending
    await sending.cancelAndWait()
    check:
      providers[0].cancelled
      not providers[0].pending

  asyncTest "a pending write refuses a second write":
    let provider = AsyncProofs(proofSize: 1, blocked: true)
    let (nodes, destination) = setupSender(provider)
    startAndDeferStop(nodes)
    let conn = nodes[0].toConnection(destination, ReplyCodec, ReplyParams).tryGet()
    defer:
      await conn.close()

    let sending = conn.writeLp(@[1.byte, 2, 3])
    checkUntilTimeout:
      provider.pending

    check "supports a single write" in await outcome(conn.writeLp(@[4.byte, 5, 6]))
    await sending.cancelAndWait()

  asyncTest "a cancel of a pending write releases its reply credentials":
    let provider = AsyncProofs(proofSize: 1, blocked: true)
    let (nodes, destination) = setupSender(provider)
    startAndDeferStop(nodes)
    let sender = nodes[0]
    let conn = sender.toConnection(destination, ReplyCodec, ReplyParams).tryGet()
    defer:
      await conn.close()

    let sending = conn.writeLp(@[1.byte, 2, 3])
    checkUntilTimeout:
      provider.pending
    check sender.surbCredsLen == 1

    await sending.cancelAndWait()
    check:
      provider.cancelled
      sender.surbCredsLen == 0

  asyncTest "a close fails a pending write and releases its reply credentials":
    let provider = AsyncProofs(proofSize: 1, blocked: true)
    let (nodes, destination) = setupSender(provider)
    startAndDeferStop(nodes)
    let sender = nodes[0]
    let conn = sender.toConnection(destination, ReplyCodec, ReplyParams).tryGet()

    let sending = conn.writeLp(@[1.byte, 2, 3])
    checkUntilTimeout:
      provider.pending
    check sender.surbCredsLen == 1

    await conn.close()
    check:
      "LPStreamClosedError" in await outcome(sending)
      provider.cancelled
      sender.surbCredsLen == 0

  asyncTest "a stop fails a pending write and releases its reply credentials":
    let provider = AsyncProofs(proofSize: 1, blocked: true)
    let (nodes, destination) = setupSender(provider)
    startAndDeferStop(nodes)
    let sender = nodes[0]
    let conn = sender.toConnection(destination, ReplyCodec, ReplyParams).tryGet()
    defer:
      await conn.close()

    let sending = conn.writeLp(@[1.byte, 2, 3])
    checkUntilTimeout:
      provider.pending
    check sender.surbCredsLen == 1

    await sender.stop()
    check:
      "mix protocol has stopped" in await outcome(sending)
      provider.cancelled
      sender.surbCredsLen == 0

  asyncTest "a stop fails a pending fire-and-forget write":
    let provider = AsyncProofs(proofSize: 1, blocked: true)
    let (nodes, destination) = setupSender(provider)
    startAndDeferStop(nodes)
    let sender = nodes[0]
    let conn = sender.toConnection(destination, ReplyCodec).tryGet()
    defer:
      await conn.close()

    let sending = conn.writeLp(@[1.byte, 2, 3])
    checkUntilTimeout:
      provider.pending

    await sender.stop()
    check:
      "mix protocol has stopped" in await outcome(sending)
      provider.cancelled

  asyncTest "after a restart a send works and its reply credentials expire":
    let provider = AsyncProofs(proofSize: 1)
    let store = SurbStore.new(ttl = 50.milliseconds, purgeInterval = 10.milliseconds)
    let (nodes, destination) = setupSender(provider, surbStore = store)
    startAndDeferStop(nodes)
    let sender = nodes[0]

    await sender.stop()
    await sender.start()

    let conn = sender.toConnection(destination, ReplyCodec, ReplyParams).tryGet()
    defer:
      await conn.close()
    await conn.writeLp(@[1.byte, 2, 3]).wait(5.seconds)
    check provider.generated == 1
    # No reply comes, so only the purge loop of the store removes the credentials.
    checkUntilTimeout:
      sender.surbCredsLen == 0
