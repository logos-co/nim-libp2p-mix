# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, results
import libp2p/[protocodec, switch, builders]
import libp2p_mix
import libp2p_mix/mix_protocol

import ../tools/[lifecycle, unittest]
import ../utils

suite "Mix Protocol - Connection API":
  asyncTeardown:
    checkTrackers()

  asyncTest "send fails when pool has not enough nodes":
    let nodes = await setupMixNodes(3) # each node's pool = 2 peers (< PathLength)
    startAndDeferStop(nodes)

    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)

    let conn = nodes[0].toConnection(destNode.toMixDestination(), nrProto.codec).expect(
        "could not build connection"
      )
    defer:
      await conn.close()

    expect LPStreamError:
      await conn.writeLp(@[1.byte, 2, 3])

  asyncTest "toConnection rejects expectReply without destReadBehavior":
    let nodes = await setupMixNodes(10) # no destReadBehavior registered
    startAndDeferStop(nodes)

    # No destination protocol needed — toConnection should fail
    let destNode = createSwitch()
    await destNode.start()
    defer:
      await destNode.stop()

    let conn = nodes[0].toConnection(
      destNode.toMixDestination(),
      ProtoCodec("/test/codec"),
      MixParameters(expectReply: Opt.some(true), numSurbs: Opt.some(byte(1))),
    )

    check:
      conn.isErr
      conn.error == "no destination read behavior for codec"

  asyncTest "read from write-only connection raises error":
    let nodes = await setupMixNodes(10)
    startAndDeferStop(nodes)

    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)

    let conn = nodes[0]
      .toConnection(
        destNode.toMixDestination(),
        nrProto.codec, # no expectReply, connection is write-only
      )
      .expect("could not build connection")
    defer:
      await conn.close()

    expect LPStreamError:
      discard await conn.readLp(1024)

  asyncTest "close wakes an indefinite pending read":
    const TestCodec = ProtoCodec("/test/close")
    let nodes = await setupMixNodes(
      2, destReadBehavior = Opt.some((codec: TestCodec, callback: readLp(1024)))
    )
    startAndDeferStop(nodes)

    let conn = nodes[0]
      .toConnection(
        nodes[1].toMixDestination(),
        TestCodec,
        MixParameters(
          expectReply: Opt.some(true),
          numSurbs: Opt.some(byte(1)),
          replyTimeout: Opt.some(InfiniteDuration),
        ),
      )
      .expect("could not build connection")

    let readFut = conn.readLp(1024)
    await conn.close()

    expect LPStreamEOFError:
      discard await readFut.wait(1.seconds)

  asyncTest "a write after a close fails":
    const TestCodec = ProtoCodec("/test/close")
    let nodes = await setupMixNodes(2)
    startAndDeferStop(nodes)

    let conn = nodes[0].toConnection(nodes[1].toMixDestination(), TestCodec).expect(
        "could not build connection"
      )
    await conn.close()

    expect LPStreamClosedError:
      await conn.writeLp(@[1.byte, 2, 3])

  asyncTest "write rejects oversized messages":
    let nodes = await setupMixNodes(10)
    startAndDeferStop(nodes)

    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)

    let conn = nodes[0].toConnection(destNode.toMixDestination(), nrProto.codec).expect(
        "could not build connection"
      )
    defer:
      await conn.close()

    # Write a message at exactly the maximum allowed size — should succeed
    let maxMessageSize = getMaxMessageSizeForCodec(nrProto.codec, 0).get()
    await conn.write(newSeq[byte](maxMessageSize))

    # Write a message one byte over the limit — should be rejected
    expect LPStreamError:
      await conn.write(newSeq[byte](maxMessageSize + 1))
