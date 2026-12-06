# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import random, results
import chronos
import libp2p/crypto/crypto
import libp2p_mix/[curve25519, key_rotation, serialization, sphinx, tag_manager, delay]
from libp2p_mix/crypto import aes_ctr, kdf
import ./tools/[unittest, crypto]

# Helper function to pad/truncate message
proc addPadding(message: openArray[byte], size: int): seq[byte] =
  if message.len >= size:
    return message[0 .. size - 1] # Truncate if larger
  else:
    result = @message
    let paddingLength = size - message.len
    result.add(newSeq[byte](paddingLength)) # Pad with zeros

# Helper function to create dummy data
proc createDummyData(
    length: int = DefaultPathLength
): (Message, seq[FieldElement], seq[FieldElement], seq[Delay], seq[Hop], Hop) =
  var
    privateKeys, publicKeys: seq[FieldElement]
    delays: seq[Delay]
    hops: seq[Hop]
  for _ in 0 ..< length:
    let (privateKey, publicKey) = generateKeyPair().expect("generate keypair error")
    privateKeys.add(privateKey)
    publicKeys.add(publicKey)
    delays.add(NoDelay)
    hops.add(Hop.init(newSeq[byte](AddrSize)))
  (
    newSeq[byte](MessageSize),
    privateKeys,
    publicKeys,
    delays,
    hops,
    Hop.init(newSeq[byte](AddrSize)),
  )

template randomI(): SURBIdentifier =
  rng().generate(SURBIdentifier)

proc exitPadding(packet: SphinxPacket, key: FieldElement, length: int): seq[byte] =
  let (header, _) = packet.get()
  let (alpha, beta, _) = header.get()
  let secret = fieldElementToBytes(
    multiplyPointWithSecret(bytesToAlphaFieldElement(alpha).get(), key)
  )
  proc headerKey(label: string): seq[byte] =
    kdf(@(label.toOpenArrayByte(0, label.high)) & secret)

  let decoded = aes_ctr(headerKey("aes_key"), headerKey("iv"), beta)
  let start = AddrSize + DelaySize + SurbIdLen
  let fillerStart = BetaSize - (length - 1) * (t + 1) * k
  decoded[start ..< fillerStart]

# Unit tests for sphinx.nim
suite "Sphinx Tests":
  var tm: TagManager

  setup:
    tm = TagManager.new()

  teardown:
    clearTags(tm)

  test "forward and SURB exits use a zero prefix and fresh random padding":
    for length in MinPathLength .. MaxPathLength:
      let (message, privateKeys, publicKeys, delays, hops, dest) =
        createDummyData(length)
      for isReply in [false, true]:
        var previous: seq[byte]
        for sample in 0 .. 1:
          var packet =
            if isReply:
              let built = createSURB(publicKeys, delays, hops, randomI(), rng())
                .expectMove("create SURB")
              useSURB(built.surb, message)
            else:
              wrapInSphinxPacket(message, publicKeys, delays, hops, dest, rng()).get()
          for i in 0 ..< length - 1:
            let step = processSphinxPacket(packet, privateKeys[i], tm).get()
            require step.status == Intermediate
            packet = SphinxPacket.deserialize(step.serializedSphinxPacket).get()

          let padding = exitPadding(packet, privateKeys[^1], length)
          check padding[0 ..< k] == newSeq[byte](k)
          let unused = padding[k .. ^1]
          if length == MaxPathLength:
            check unused.len == 0
          else:
            check unused != newSeq[byte](unused.len)
            if sample > 0:
              check unused != previous
            previous = unused
          let terminal = processSphinxPacket(packet, privateKeys[^1], tm).get()
          check terminal.status == (if isReply: Reply else: Exit)

  test "all supported path lengths retain packet size and deliver forward payloads":
    for length in MinPathLength .. MaxPathLength:
      var (message, privateKeys, publicKeys, delays, hops, dest) =
        createDummyData(length)
      for i in 0 ..< message.len:
        message[i] = byte(i mod 251)
      var packet =
        wrapInSphinxPacket(message, publicKeys, delays, hops, dest, rng()).get()
      for position in 0 ..< length:
        check packet.serialize().len == PacketSize
        let processed = processSphinxPacket(packet, privateKeys[position], tm).get()
        if position == length - 1:
          check processed.status == Exit
          check processed.messageChunk == message
        else:
          require processed.status == Intermediate
          check processed.serializedSphinxPacket.len == PacketSize
          packet = SphinxPacket.deserialize(processed.serializedSphinxPacket).get()

  test "all supported SURB lengths retain size and recover replies":
    for length in MinPathLength .. MaxPathLength:
      var (message, privateKeys, publicKeys, delays, hops, _) = createDummyData(length)
      for i in 0 ..< message.len:
        message[i] = byte(i mod 251)
      let created =
        createSURB(publicKeys, delays, hops, randomI(), rng()).expectMove("create SURB")
      check created.surb.serializeSurb().get().len == SurbSize
      let surb = deserializeSurb(created.surb.serializeSurb().get()).get()
      var packet = useSURB(surb, message)
      for position in 0 ..< length:
        check packet.serialize().len == PacketSize
        let processed = processSphinxPacket(packet, privateKeys[position], tm).get()
        if position == length - 1:
          require processed.status == Reply
          let reply = RawSurbReply(
            identifier: processed.id, encryptedPayload: processed.delta_prime
          )
          check recoverSphinxReply(created.credential, reply).get() == message
        else:
          require processed.status == Intermediate
          packet = SphinxPacket.deserialize(processed.serializedSphinxPacket).get()

  test "construction rejects unsupported lengths and mismatched arrays":
    for length in [0, 1, 2, MaxPathLength + 1]:
      let (message, _, keys, delays, hops, dest) = createDummyData(length)
      check wrapInSphinxPacket(message, keys, delays, hops, dest, rng()).isErr
      check createSURB(keys, delays, hops, randomI(), rng()).isErr
    let (message, _, keys, delays, hops, dest) = createDummyData()
    check wrapInSphinxPacket(message, keys, delays[0 .. 1], hops, dest, rng()).isErr
    check wrapInSphinxPacket(message, keys, delays, hops[0 .. 1], dest, rng()).isErr
    check createSURB(keys, delays[0 .. 1], hops, randomI(), rng()).isErr
    check createSURB(keys, delays, hops[0 .. 1], randomI(), rng()).isErr

  test "sphinx wrap and process":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()

    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    let packetBytes = sp.serialize()

    check packetBytes.len == PacketSize

    let packet = SphinxPacket.deserialize(packetBytes).expect("Sphinx wrap error")

    let processedSP1 =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")

    check:
      processedSP1.status == Intermediate
      processedSP1.serializedSphinxPacket.len == PacketSize

    let processedPacket1 = SphinxPacket
      .deserialize(processedSP1.serializedSphinxPacket)
      .expect("Sphinx wrap error")

    let processedSP2 = processSphinxPacket(processedPacket1, privateKeys[1], tm).expect(
        "Sphinx processing error"
      )

    check:
      processedSP2.status == Intermediate
      processedSP2.serializedSphinxPacket.len == PacketSize

    let processedPacket2 = SphinxPacket
      .deserialize(processedSP2.serializedSphinxPacket)
      .expect("Sphinx wrap error")

    let processedSP3 = processSphinxPacket(processedPacket2, privateKeys[2], tm).expect(
        "Sphinx processing error"
      )

    check:
      processedSP3.status == Exit
      processedSP3.messageChunk == message

  test "sphinx exit rejects tampered payload":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()

    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()
    check packetBytes.len == PacketSize

    # Flip a byte in the payload (delta) region. The header and its MAC are
    # untouched, so the packet still routes hop-to-hop; the LIONESS wide-block
    # PRP scrambles the whole payload, so only the exit's zero-prefix integrity
    # check should catch the tampering.
    check packetBytes.len > HeaderSize + 500
    packetBytes[HeaderSize + 500] = packetBytes[HeaderSize + 500] xor 0x01

    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    let sp1 = processSphinxPacket(packet, privateKeys[0], tm).expect("hop0 error")
    check sp1.status == Intermediate

    let p1 =
      SphinxPacket.deserialize(sp1.serializedSphinxPacket).expect("deserialize error")
    let sp2 = processSphinxPacket(p1, privateKeys[1], tm).expect("hop1 error")
    check sp2.status == Intermediate

    let p2 =
      SphinxPacket.deserialize(sp2.serializedSphinxPacket).expect("deserialize error")

    # Exit must reject the tampered payload (integrity prefix no longer zero).
    check processSphinxPacket(p2, privateKeys[2], tm).isErr

  test "sphinx wrap empty public keys":
    let (message, _, _, delay, _, dest) = createDummyData()
    check wrapInSphinxPacket(message, @[], delay, @[], dest, rng()).isErr

  test "sphinx_wrap_requires_rng":
    let (message, _, publicKeys, delay, hops, dest) = createDummyData()
    check wrapInSphinxPacket(message, publicKeys, delay, hops, dest, nil).error ==
      "rng must not be nil"

  test "sphinx_process_invalid_mac":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "Sphinx wrap error"
      )
    let packetBytes = sp.serialize()

    check packetBytes.len == PacketSize

    # Corrupt the MAC for testing
    var tamperedPacketBytes = packetBytes
    tamperedPacketBytes[0] = packetBytes[0] xor 0x01

    let tamperedPacket =
      SphinxPacket.deserialize(tamperedPacketBytes).expect("Sphinx wrap error")
    let invalidMacPkt = processSphinxPacket(tamperedPacket, privateKeys[0], tm).expect(
        "Sphinx processing error"
      )

    check invalidMacPkt.status == InvalidMAC
    check tm.len == 0

  test "invalid MAC with replay precheck does not add tag":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    # Keep alpha valid but break the authenticated beta data.
    packetBytes[AlphaSize] = packetBytes[AlphaSize] xor 0x01

    let tamperedPacket =
      SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    let replay =
      checkReplay(tamperedPacket, privateKeys[0], tm).expect("checkReplay error")
    check:
      not replay.isReplay
      tm.len == 0

    let processed = processSphinxPacket(
        tamperedPacket, privateKeys[0], tm, Opt.some(replay.sharedSecret)
      )
      .expect("processing error")
    check:
      processed.status == InvalidMAC
      tm.len == 0

    let replayAgain =
      checkReplay(tamperedPacket, privateKeys[0], tm).expect("checkReplay error")
    check not replayAgain.isReplay

  test "all-zero alpha is rejected before processing":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    for i in 0 ..< AlphaSize:
      packetBytes[i] = 0

    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    check checkReplay(packet, privateKeys[0], tm).isErr()
    check processSphinxPacket(packet, privateKeys[0], tm).isErr()

    let zeroSecret =
      bytesToFieldElement(newSeq[byte](FieldElementSize)).expect("zero field element")
    check processSphinxPacket(packet, privateKeys[0], tm, Opt.some(zeroSecret)).isErr()

  test "zero supplied sharedSecret is rejected":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    let packet = SphinxPacket.deserialize(sp.serialize()).expect("deserialize error")
    let zeroSecret =
      bytesToFieldElement(newSeq[byte](FieldElementSize)).expect("zero field element")

    check processSphinxPacket(packet, privateKeys[0], tm, Opt.some(zeroSecret)).isErr()

  test "canonical low-order alpha is rejected after shared-secret computation":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    # u = 1 is canonical and non-zero, but low-order for Curve25519.
    for i in 0 ..< AlphaSize:
      packetBytes[i] = 0
    packetBytes[0] = 1

    check bytesToAlphaFieldElement(packetBytes[0 .. AlphaSize - 1]).isOk()

    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    check checkReplay(packet, privateKeys[0], tm).isErr()
    check processSphinxPacket(packet, privateKeys[0], tm).isErr()

  test "invalid alpha is rejected even when a valid sharedSecret is supplied":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    # A real, non-zero shared secret for hop 0, derived from the untampered
    # packet. checkReplay does not store a tag, so tm stays clean.
    let goodPacket = SphinxPacket.deserialize(packetBytes).expect("deserialize error")
    let (_, validSecret) =
      checkReplay(goodPacket, privateKeys[0], tm).expect("checkReplay error")
    check not validSecret.isZeroFieldElement()

    # Corrupt alpha to a non-canonical (all-zero) encoding. Even with a valid
    # supplied secret, alpha validation must run first and reject the packet,
    # so a caller cannot bypass the public-input checks.
    for i in 0 ..< AlphaSize:
      packetBytes[i] = 0

    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    check processSphinxPacket(packet, privateKeys[0], tm, Opt.some(validSecret)).isErr()

  test "tampered Beta invalidates MAC":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    # Tamper a byte in Beta
    packetBytes[AlphaSize] = packetBytes[AlphaSize] xor 0x01

    let tamperedPacket =
      SphinxPacket.deserialize(packetBytes).expect("deserialize error")
    let processed =
      processSphinxPacket(tamperedPacket, privateKeys[0], tm).expect("processing error")

    check processed.status == InvalidMAC

  test "tampered Gamma invalidates MAC":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    # Tamper a byte in Gamma
    let gammaOffset = AlphaSize + BetaSize
    packetBytes[gammaOffset] = packetBytes[gammaOffset] xor 0x01

    let tamperedPacket =
      SphinxPacket.deserialize(packetBytes).expect("deserialize error")
    let processed =
      processSphinxPacket(tamperedPacket, privateKeys[0], tm).expect("processing error")

    check processed.status == InvalidMAC

  test "tampered Delta passes MAC but corrupts message":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    # Tamper a byte in Delta
    packetBytes[HeaderSize] = packetBytes[HeaderSize] xor 0x01

    let tamperedPacket =
      SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    # MAC passes at intermediate hops - proving MAC only covers Beta, not Delta
    let processedSP1 =
      processSphinxPacket(tamperedPacket, privateKeys[0], tm).expect("processing error")
    check processedSP1.status == Intermediate

    let packet2 = SphinxPacket.deserialize(processedSP1.serializedSphinxPacket).expect(
        "deserialize error"
      )
    let processedSP2 =
      processSphinxPacket(packet2, privateKeys[1], tm).expect("processing error")
    check processedSP2.status == Intermediate

    # At exit, the delta integrity check catches the corruption (not MAC)
    let packet3 = SphinxPacket.deserialize(processedSP2.serializedSphinxPacket).expect(
        "deserialize error"
      )
    let exitResult = processSphinxPacket(packet3, privateKeys[2], tm)
    check:
      exitResult.isErr()
      exitResult.error() == "payload integrity check failed"

  test "sphinx process duplicate tag":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()

    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "Sphinx wrap error"
      )
    let packetBytes = sp.serialize()

    check packetBytes.len == PacketSize

    let packet = SphinxPacket.deserialize(packetBytes).expect("Sphinx wrap error")

    # Process the packet twice to test duplicate tag handling
    let processedSP1 =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")

    check processedSP1.status == Intermediate

    let processedSP2 =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")

    check processedSP2.status == Duplicate

  test "sphinx reports replay cache capacity separately from duplicates":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let packet = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng())
      .expect("Sphinx wrap error")
    var bounded = TagManager.new(maxTags = 1, autoStart = false)
    bounded.addTag(default(Tag))

    let processed = processSphinxPacket(packet, privateKeys[0], bounded).expect(
        "Sphinx processing error"
      )

    check processed.status == ReplayCacheFull

  test "alpha high-bit malleability is rejected as non-canonical":
    # Flipping α's RFC 7748-masked top bit yields different α bytes but the same
    # shared secret s. It used to slip through and be caught later by the H(s)
    # replay tag; now the canonical-α check rejects the non-canonical encoding
    # (top bit set ⇒ value ≥ 2^255 > p) outright, which is strictly stronger.
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()

    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "Sphinx wrap error"
      )
    let packetBytes = sp.serialize()

    # seq assignment copies, so flipping malleatedBytes leaves packetBytes intact
    var malleatedBytes = packetBytes
    malleatedBytes[AlphaSize - 1] = packetBytes[AlphaSize - 1] xor 0x80
    check malleatedBytes != packetBytes

    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")
    let malleated = SphinxPacket.deserialize(malleatedBytes).expect("deserialize error")

    let first =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")
    check first.status == Intermediate

    check processSphinxPacket(malleated, privateKeys[0], tm).isErr()

  test "checkReplay rejects alpha high-bit malleability as non-canonical":
    # Same α-malleability as the test above, exercised through the production path:
    # mix_protocol calls checkReplay (read-only) then processSphinxPacket. The
    # original packet processes normally; the malleated copy is non-canonical, so
    # checkReplay rejects it before the H(s) replay check rather than flagging it.
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    let packetBytes = sp.serialize()

    # seq assignment copies, so flipping malleatedBytes leaves packetBytes intact
    var malleatedBytes = packetBytes
    malleatedBytes[AlphaSize - 1] = packetBytes[AlphaSize - 1] xor 0x80
    check malleatedBytes != packetBytes

    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")
    let malleated = SphinxPacket.deserialize(malleatedBytes).expect("deserialize error")

    # Original packet: checkReplay reports no replay, then processSphinxPacket stores
    # the H(s) tag post-MAC (mirroring the mix_protocol pre-validated path).
    let first = checkReplay(packet, privateKeys[0], tm).expect("checkReplay error")
    check not first.isReplay

    let processed = processSphinxPacket(
        packet, privateKeys[0], tm, Opt.some(first.sharedSecret)
      )
      .expect("processing error")
    check processed.status == Intermediate

    # The malleated copy is non-canonical, so checkReplay rejects it outright.
    check checkReplay(malleated, privateKeys[0], tm).isErr()

  test "sphinx wrap and process message sizes":
    let MessageSizes = @[32, 64, 128, 256, 512]
    for size in MessageSizes:
      let (_, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
      var message = newSeq[byte](size)
      randomize()
      for i in 0 ..< size:
        message[i] = byte(rand(256))
      let paddedMessage = addPadding(message, MessageSize)

      let sp = wrapInSphinxPacket(paddedMessage, publicKeys, delay, hops, dest, rng())
        .expect("Sphinx wrap error")
      let packetBytes = sp.serialize()

      check packetBytes.len == PacketSize

      let packet = SphinxPacket.deserialize(packetBytes).expect("Sphinx wrap error")

      let processedSP1 = processSphinxPacket(packet, privateKeys[0], tm).expect(
          "Sphinx processing error"
        )

      check:
        processedSP1.status == Intermediate
        processedSP1.serializedSphinxPacket.len == PacketSize

      let processedPacket1 = SphinxPacket
        .deserialize(processedSP1.serializedSphinxPacket)
        .expect("Sphinx wrap error")

      let processedSP2 = processSphinxPacket(processedPacket1, privateKeys[1], tm)
        .expect("Sphinx processing error")

      check:
        processedSP2.status == Intermediate
        processedSP2.serializedSphinxPacket.len == PacketSize

      let processedPacket2 = SphinxPacket
        .deserialize(processedSP2.serializedSphinxPacket)
        .expect("Sphinx wrap error")

      let processedSP3 = processSphinxPacket(processedPacket2, privateKeys[2], tm)
        .expect("Error in Sphinx processing")

      check:
        processedSP3.status == Exit
        processedSP3.messageChunk == paddedMessage

  test "create and use surb":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()

    var created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
        "Create SURB error"
      )
    let packetBytes = useSURB(created.surb, message).serialize()

    check packetBytes.len == PacketSize

    let packet = SphinxPacket.deserialize(packetBytes).expect("Sphinx wrap error")
    let processedSP1 =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")

    check:
      processedSP1.status == Intermediate
      processedSP1.serializedSphinxPacket.len == PacketSize

    let processedPacket1 = SphinxPacket
      .deserialize(processedSP1.serializedSphinxPacket)
      .expect("Sphinx wrap error")

    let processedSP2 = processSphinxPacket(processedPacket1, privateKeys[1], tm).expect(
        "Sphinx processing error"
      )

    check:
      processedSP2.status == Intermediate
      processedSP2.serializedSphinxPacket.len == PacketSize

    let processedPacket2 = SphinxPacket
      .deserialize(processedSP2.serializedSphinxPacket)
      .expect("Sphinx wrap error")

    let processedSP3 = processSphinxPacket(processedPacket2, privateKeys[2], tm).expect(
        "Sphinx processing error"
      )

    check processedSP3.status == Reply

    let rawReply = RawSurbReply(
      identifier: created.credential.identifier,
      encryptedPayload: processedSP3.delta_prime,
    )

    var wrongId = rawReply.identifier
    wrongId[0] = wrongId[0] xor 0x01
    check recoverSphinxReply(
      created.credential,
      RawSurbReply(identifier: wrongId, encryptedPayload: rawReply.encryptedPayload),
    ).isErr

    check recoverSphinxReply(created.credential, rawReply).get() == message
    created.credential.wipe()
    check recoverSphinxReply(created.credential, rawReply).isErr

  test "surb reply rejects tampered payload":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()

    let created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
        "Create SURB error"
      )
    var packetBytes = useSURB(created.surb, message).serialize()
    check packetBytes.len == PacketSize

    # Flip a byte in the reply payload (delta). Routing is unaffected, so the
    # packet still reaches Reply status; the integrity-prefix check in
    # recoverSphinxReply must reject it after the return-path layers are removed.
    check packetBytes.len > HeaderSize + 500
    packetBytes[HeaderSize + 500] = packetBytes[HeaderSize + 500] xor 0x01

    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    let sp1 = processSphinxPacket(packet, privateKeys[0], tm).expect("hop0 error")
    check sp1.status == Intermediate

    let p1 =
      SphinxPacket.deserialize(sp1.serializedSphinxPacket).expect("deserialize error")
    let sp2 = processSphinxPacket(p1, privateKeys[1], tm).expect("hop1 error")
    check sp2.status == Intermediate

    let p2 =
      SphinxPacket.deserialize(sp2.serializedSphinxPacket).expect("deserialize error")
    let sp3 = processSphinxPacket(p2, privateKeys[2], tm).expect("hop2 error")
    check sp3.status == Reply

    # The tampered reply must be rejected by the integrity check.
    check recoverSphinxReply(
      created.credential,
      RawSurbReply(
        identifier: created.credential.identifier, encryptedPayload: sp3.delta_prime
      ),
    ).isErr

  test "create surb empty public keys":
    let (_, _, _, delay, _, _) = createDummyData()
    check createSURB(@[], delay, @[], randomI(), rng()).isErr()

  test "create surb with zero id returns error":
    let (_, _, publicKeys, delay, hops, _) = createDummyData()
    let zeroId = default(SURBIdentifier)
    let res = createSURB(publicKeys, delay, hops, zeroId, rng())
    check:
      res.isErr()
      res.error == "id should be initialized"

  test "create surb with nil rng returns error":
    let (_, _, publicKeys, delay, hops, _) = createDummyData()
    let res = createSURB(publicKeys, delay, hops, randomI(), nil)
    check:
      res.isErr()
      res.error == "rng must not be nil"

  test "surb sphinx process invalid mac":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()

    let surb = createSURB(publicKeys, delay, hops, randomI(), rng())
      .expect("Create SURB error").surb

    let packetBytes = useSURB(surb, message).serialize()

    check packetBytes.len == PacketSize

    # Corrupt the MAC for testing
    var tamperedPacketBytes = packetBytes
    tamperedPacketBytes[0] = packetBytes[0] xor 0x01

    let tamperedPacket =
      SphinxPacket.deserialize(tamperedPacketBytes).expect("Sphinx wrap error")

    let processedSP1 = processSphinxPacket(tamperedPacket, privateKeys[0], tm).expect(
        "Sphinx processing error"
      )

    check processedSP1.status == InvalidMAC

  test "surb sphinx process duplicate tag":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()

    let surb = createSURB(publicKeys, delay, hops, randomI(), rng())
      .expect("Create SURB error").surb

    let packetBytes = useSURB(surb, message).serialize()

    check packetBytes.len == PacketSize

    let packet = SphinxPacket.deserialize(packetBytes).expect("Sphinx wrap error")

    # Process the packet twice to test duplicate tag handling
    let processedSP1 =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")

    check processedSP1.status == Intermediate

    let processedSP2 =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")

    check processedSP2.status == Duplicate

  test "create and use surb message sizes":
    let messageSizes = @[32, 64, 128, 256, 512]
    for size in messageSizes:
      let (_, privateKeys, publicKeys, delay, hops, _) = createDummyData()
      var message = newSeq[byte](size)
      randomize()
      for i in 0 ..< size:
        message[i] = byte(rand(256))
      let paddedMessage = addPadding(message, MessageSize)

      let created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
          "Create SURB error"
        )

      let packetBytes = useSURB(created.surb, Message(paddedMessage)).serialize()

      check packetBytes.len == PacketSize

      let packet = SphinxPacket.deserialize(packetBytes).expect("Sphinx wrap error")

      let processedSP1 = processSphinxPacket(packet, privateKeys[0], tm).expect(
          "Sphinx processing error"
        )

      check:
        processedSP1.status == Intermediate
        processedSP1.serializedSphinxPacket.len == PacketSize

      let processedPacket1 = SphinxPacket
        .deserialize(processedSP1.serializedSphinxPacket)
        .expect("Sphinx wrap error")

      let processedSP2 = processSphinxPacket(processedPacket1, privateKeys[1], tm)
        .expect("Sphinx processing error")

      check:
        processedSP2.status == Intermediate
        processedSP2.serializedSphinxPacket.len == PacketSize

      let processedPacket2 = SphinxPacket
        .deserialize(processedSP2.serializedSphinxPacket)
        .expect("Sphinx wrap error")

      let processedSP3 = processSphinxPacket(processedPacket2, privateKeys[2], tm)
        .expect("Sphinx processing error")

      check processedSP3.status == Reply

      let msg = recoverSphinxReply(
          created.credential,
          RawSurbReply(
            identifier: created.credential.identifier,
            encryptedPayload: processedSP3.delta_prime,
          ),
        )
        .expect("Reply processing failed")

      check paddedMessage == msg

  test "checkReplay does not add tags before processing":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    let packet = SphinxPacket.deserialize(sp.serialize()).expect("deserialize error")

    # First check - not a replay
    let first = checkReplay(packet, privateKeys[0], tm).expect("checkReplay error")
    check:
      not first.isReplay
      tm.len == 0

    # Prechecking does not add unauthenticated replay tags.
    let second = checkReplay(packet, privateKeys[0], tm).expect("checkReplay error")
    check:
      not second.isReplay
      tm.len == 0

    # Shared secret should be the same both times
    check first.sharedSecret == second.sharedSecret

    let processed = processSphinxPacket(
        packet, privateKeys[0], tm, Opt.some(first.sharedSecret)
      )
      .expect("processing error")
    check processed.status == Intermediate

    let third = checkReplay(packet, privateKeys[0], tm).expect("checkReplay error")
    check third.isReplay

  test "processSphinxPacket with reused sharedSecret":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    let packet = SphinxPacket.deserialize(sp.serialize()).expect("deserialize error")

    # Normal path
    let normal =
      processSphinxPacket(packet, privateKeys[0], tm).expect("normal processing error")

    # Reused sharedSecret
    var tm2 = TagManager.new(autoStart = false)
    let replay = checkReplay(packet, privateKeys[0], tm2).expect("checkReplay error")
    check not replay.isReplay

    let reused = processSphinxPacket(
        packet, privateKeys[0], tm2, Opt.some(replay.sharedSecret)
      )
      .expect("reused processing error")

    check:
      normal.status == reused.status
      normal.serializedSphinxPacket == reused.serializedSphinxPacket

suite "Sphinx Key Rotation":
  let start = Moment.init(1_000_000, Second)

  var
    config: KeyRotationConfig
    ring: MixKeyRing

  template rotated(): Moment =
    ## After the first rotation: the current key, and the key it replaced.
    start + config.rotationInterval

  setup:
    config = KeyRotationConfig.init().expect("default config")
    ring = MixKeyRing.new(config, rng(), replayTableCapacity = 16)
    ring.update(start)
    ring.update(rotated())

  proc packetFor(firstHopKey: FieldElement): SphinxPacket =
    ## A packet whose first hop is built for firstHopKey.
    var (message, _, publicKeys, delay, hops, dest) = createDummyData()
    publicKeys[0] = firstHopKey
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    SphinxPacket.deserialize(sp.serialize()).expect("deserialize error")

  test "matchKey finds the key the packet was built for":
    let candidates = ring.candidates(rotated())
    check candidates.len == 2

    for key in candidates:
      let match =
        matchKey(packetFor(key.publicKey), candidates).expect("matchKey error")
      check:
        match.status == KeyMatched
        match.key == key

  test "matchKey stores no tag":
    let candidates = ring.candidates(rotated())
    let match =
      matchKey(packetFor(candidates[1].publicKey), candidates).expect("matchKey error")
    check:
      match.status == KeyMatched
      candidates[0].tagCount == 0
      candidates[1].tagCount == 0

  test "a packet built for no candidate stores no tag":
    let candidates = ring.candidates(rotated())
    let (_, otherKey) = generateKeyPair().expect("generate keypair error")
    let packet = packetFor(otherKey)

    check:
      matchKey(packet, candidates).expect("matchKey error").status == NoKeyMatched
      candidates[0].tagCount == 0
      candidates[1].tagCount == 0

  test "the tag is stored only in the matched key's replay table":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[1].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")

    let processed = processSphinxPacket(packet, match).expect("processing error")
    check:
      processed.status == Intermediate
      candidates[0].tagCount == 0
      candidates[1].tagCount == 1

  test "processing a match consumes it":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")

    discard processSphinxPacket(packet, match).expect("processing error")
    check:
      match.status == NoKeyMatched
      processSphinxPacket(packet, match).error == "Unmatched packet: NoKeyMatched"

  test "wiping a match leaves nothing to process":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")
    check match.status == KeyMatched

    match.wipe()
    check:
      match.status == NoKeyMatched
      processSphinxPacket(packet, match).error == "Unmatched packet: NoKeyMatched"
      candidates[0].tagCount == 0

  test "processSphinxPacket rejects an unmatched packet":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var first = matchKey(packet, candidates).expect("matchKey error")
    discard processSphinxPacket(packet, first).expect("processing error")

    var match = matchKey(packet, candidates).expect("matchKey error")
    check:
      match.status == KeyReplayed
      processSphinxPacket(packet, match).error == "Unmatched packet: KeyReplayed"

  test "matchKey rejects a low-order alpha":
    var packetBytes = packetFor(ring.currentPublicKey().get()).serialize()
    for i in 0 ..< FieldElementSize:
      packetBytes[i] = 0
    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    check matchKey(packet, ring.candidates(rotated())).isErr

  test "a match applied to another packet stores no tag":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")

    check:
      processSphinxPacket(packetFor(candidates[0].publicKey), match)
        .expect("processing error").status == InvalidMAC
      candidates[0].tagCount == 0

  test "a replay is detected under the current key":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")
    discard processSphinxPacket(packet, match).expect("processing error")

    check matchKey(packet, candidates).expect("matchKey error").status == KeyReplayed

  test "a replay is detected under an old key":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[1].publicKey)
    var
      match = matchKey(packet, candidates).expect("matchKey error")
      matchedBeforeFirst = matchKey(packet, candidates).expect("matchKey error")
    discard processSphinxPacket(packet, match).expect("processing error")

    check:
      matchKey(packet, candidates).expect("matchKey error").status == KeyReplayed
      processSphinxPacket(packet, matchedBeforeFirst).expect("processing error").status ==
        Duplicate

  test "a key destroyed after matchKey does not process the packet":
    let candidates = ring.candidates(rotated())
    let replaced = candidates[1]

    let packet = packetFor(replaced.publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")
    check match.key == replaced

    ring.update(rotated() + config.graceWindow)
    check:
      replaced.isDestroyed
      processSphinxPacket(packet, match).error == "Destroyed mix key"
      matchKey(packet, candidates).expect("matchKey error").status == NoKeyMatched

  test "a full replay table discards new packets and still detects replays":
    let small = MixKeyRing.new(config, rng(), replayTableCapacity = 1)
    small.update(start)
    let key = small.candidates(start)[0]
    let
      candidates = @[key]
      first = packetFor(key.publicKey)
      second = packetFor(key.publicKey)
    var
      firstMatch = matchKey(first, candidates).expect("matchKey error")
      secondMatch = matchKey(second, candidates).expect("matchKey error")

    check:
      processSphinxPacket(first, firstMatch).expect("processing error").status ==
        Intermediate
      processSphinxPacket(second, secondMatch).expect("processing error").status ==
        ReplayCacheFull
      key.tagCount == 1
      matchKey(second, candidates).expect("matchKey error").status == KeyTableFull
      matchKey(first, candidates).expect("matchKey error").status == KeyReplayed

  test "a packet is processed end to end under each hop's current key":
    let (message, _, _, delay, hops, dest) = createDummyData()
    var
      rings: seq[MixKeyRing]
      publicKeys: seq[FieldElement]
    for _ in 0 ..< PathLength:
      let hopRing = MixKeyRing.new(config, rng(), replayTableCapacity = 16)
      hopRing.update(start)
      rings.add(hopRing)
      publicKeys.add(hopRing.currentPublicKey().get())

    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packet = SphinxPacket.deserialize(sp.serialize()).expect("deserialize error")

    for i, hopRing in rings:
      var match = matchKey(packet, hopRing.candidates(start)).expect("matchKey error")
      check match.status == KeyMatched
      let processed = processSphinxPacket(packet, match).expect("processing error")
      if i < rings.high:
        check processed.status == Intermediate
        packet = SphinxPacket.deserialize(processed.serializedSphinxPacket).expect(
            "deserialize error"
          )
      else:
        check:
          processed.status == Exit
          processed.messageChunk == message
