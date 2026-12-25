# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Logos

{.used.}

import std/tables
import chronos, results
import libp2p/[builders, switch]
import libp2p/protocols/protocol
import libp2p/stream/connection
import libp2p_mix/[exit_layer, exit_connection, multiaddr, serialization]
import ../tools/unittest
import ../utils

const SurbHoldCodec = "/mix/test/surb-hold"

proc setupExit(
    destHandler: LPProtoHandler,
    replies: ref int,
    holdTime = 100.milliseconds,
    countsHidden = false,
): Future[tuple[exit, dest: Switch, layer: ExitLayer, destHop: Hop]] {.async.} =
  ## An exit with a configurable SURB hold time, and a destination that runs
  ## destHandler for SurbHoldCodec.
  let dest = createSwitch()
  dest.mount(LPProtocol.new(codecs = @[SurbHoldCodec], handler = destHandler))
  await dest.start()
  let exit = createSwitch()
  await exit.start()

  let behaviors = newTable[string, DestReadBehavior]()
  behaviors[SurbHoldCodec] = DestReadBehavior(
    callback: proc(
        conn: Connection
    ): Future[seq[byte]] {.async: (raises: [CancelledError, LPStreamError]).} =
      await conn.readLp(1024)
  )
  let layer = ExitLayer.init(
    exit,
    proc(surb: SURB, message: seq[byte]) {.async: (raises: [CancelledError]).} =
      replies[] += 1,
    behaviors,
    surbHoldTime = Opt.some(holdTime),
    countsHidden = countsHidden,
  )
  let destHop = Hop.init(
    multiAddrToBytes(dest.peerInfo.peerId, dest.peerInfo.addrs[0]).expect("dest hop")
  )
  (exit, dest, layer, destHop)

suite "Exit SURB hold time":
  asyncTest "an exit replies when the destination responds within the hold time":
    let replies = new int
    let (exit, dest, layer, destHop) = await setupExit(
      proc(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
        try:
          await conn.writeLp(@[3.byte])
        except LPStreamError:
          check false
      ,
      replies,
      holdTime = 2.seconds, # Allow connection setup; the expiry test retains 100ms.
    )
    defer:
      await exit.stop()
      await dest.stop()

    await layer.onMessage(SurbHoldCodec, @[1.byte], destHop, @[SURB(key: @[2.byte])])
    check replies[] == 1

  asyncTest "an exit drops SURBs whose hold time ends before the destination responds":
    let replies = new int
    let respond = newAsyncEvent()
    let (exit, dest, layer, destHop) = await setupExit(
      proc(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
        await respond.wait()
      ,
      replies,
    )
    defer:
      respond.fire()
      await exit.stop()
      await dest.stop()

    let expired = errorCount("ExitLayer", "SURB_EXPIRED")
    let start = Moment.now()
    await layer
      .onMessage(SurbHoldCodec, @[1.byte], destHop, @[SURB(key: @[2.byte])])
      .wait(2.seconds)
    check:
      replies[] == 0
      Moment.now() - start >= 100.milliseconds
      errorCount("ExitLayer", "SURB_EXPIRED") == expired + 1

  asyncTest "an exit with hidden counts leaves the SURB expiry metric unchanged":
    let replies = new int
    let respond = newAsyncEvent()
    let (exit, dest, layer, destHop) = await setupExit(
      proc(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
        await respond.wait()
      ,
      replies,
      countsHidden = true,
    )
    defer:
      respond.fire()
      await exit.stop()
      await dest.stop()
    let expired = errorCount("ExitLayer", "SURB_EXPIRED")

    await layer
      .onMessage(SurbHoldCodec, @[1.byte], destHop, @[SURB(key: @[2.byte])])
      .wait(2.seconds)
    check:
      replies[] == 0
      errorCount("ExitLayer", "SURB_EXPIRED") == expired

suite "Exit SURB ownership":
  asyncTest "automatic replies only use unclaimed SURBs":
    for scenario in [(false, true), (true, true), (false, false)]:
      let (claim, writeResponse) = scenario
      var replies = 0
      var response: seq[byte]
      let sw = SwitchBuilder.new().withTcpTransport().withMplex().withNoise().build()
      let layer = ExitLayer.init(
        sw,
        proc(surb: SURB, message: seq[byte]) {.async: (raises: [CancelledError]).} =
          inc replies
          response = message,
        newTable[string, DestReadBehavior](),
      )
      sw.mount(
        LPProtocol.new(
          codecs = @["/mix/test/surb-ownership"],
          handler = proc(
              conn: Connection, proto: string
          ) {.async: (raises: [CancelledError]).} =
            if claim:
              check MixExitConnection(conn).takeSURBs().len == 1
            if writeResponse:
              try:
                await conn.write(@[3.byte])
              except LPStreamError:
                check false
          ,
        )
      )
      await layer.onMessage(
        "/mix/test/surb-ownership", @[1.byte], Hop(), @[SURB(key: @[2.byte])]
      )
      check replies == (if claim: 0 else: 1)
      if not claim:
        check response == (if writeResponse: @[3.byte] else: newSeq[byte]())
      await sw.stop()

  asyncTest "handler cancellation propagates":
    const Codec = "/mix/test/cancellation"
    let
      sw = SwitchBuilder.new().withTcpTransport().withMplex().withNoise().build()
      handlerStarted = newAsyncEvent()
      handlerGate = newAsyncEvent()
      layer = ExitLayer.init(
        sw,
        proc(surb: SURB, message: seq[byte]) {.async: (raises: [CancelledError]).} =
          discard,
        newTable[string, DestReadBehavior](),
      )
    defer:
      await sw.stop()

    var handlerCancelled = false
    sw.mount(
      LPProtocol.new(
        codecs = @[Codec],
        handler = proc(
            conn: Connection, proto: string
        ) {.async: (raises: [CancelledError]).} =
          handlerStarted.fire()
          try:
            await handlerGate.wait()
          except CancelledError as exc:
            handlerCancelled = true
            raise exc,
      )
    )

    let messageFut = layer.onMessage(Codec, @[1.byte], Hop(), @[])
    await handlerStarted.wait().wait(1.seconds)
    await messageFut.cancelAndWait()

    check:
      handlerCancelled
      messageFut.cancelled()
  asyncTest "cancelling an exit reply cancels and awaits every pending send":
    let sw = SwitchBuilder.new().withTcpTransport().withMplex().withNoise().build()
    defer:
      await sw.stop()
    var pending, cancelled: int
    let allPending = newAsyncEvent()
    let allCancelled = newAsyncEvent()
    let blocked = newAsyncEvent()
    let cleanupDone = newAsyncEvent()
    proc fakeReplyDialer(
        surb: SURB, message: seq[byte]
    ) {.async: (raises: [CancelledError]).} =
      inc pending
      if pending == 3:
        allPending.fire()
      try:
        await blocked.wait()
      except CancelledError as exc:
        inc cancelled
        if cancelled == 3:
          allCancelled.fire()
        raise exc
      finally:
        # A cancelled send can still have work to finish. The reply must wait
        # for it, so each send ends only when the test opens this event.
        await noCancel cleanupDone.wait()
        dec pending

    proc handle(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
      try:
        await conn.write(@[3.byte])
      except LPStreamError:
        check false

    let layer =
      ExitLayer.init(sw, fakeReplyDialer, newTable[string, DestReadBehavior]())
    sw.mount(LPProtocol.new(codecs = @["/mix/test/reply-cancel"], handler = handle))
    let replying = layer.onMessage(
      "/mix/test/reply-cancel",
      @[1.byte],
      Hop(),
      @[SURB(key: @[2.byte]), SURB(key: @[3.byte]), SURB(key: @[4.byte])],
    )
    await allPending.wait().wait(2.seconds)
    check pending == 3
    let cancelling = replying.cancelAndWait()
    await allCancelled.wait().wait(2.seconds)
    check:
      cancelled == 3
      pending == 3
    # The sends are still in their cleanup, so the reply must not end yet.
    check not await cancelling.join().withTimeout(200.milliseconds)
    check not replying.finished
    cleanupDone.fire()
    await cancelling.wait(2.seconds)
    check:
      pending == 0
      replying.cancelled
