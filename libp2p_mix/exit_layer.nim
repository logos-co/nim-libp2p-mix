# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import chronicles, chronos, metrics, results, std/sequtils, std/tables
import libp2p/builders
import libp2p/stream/connection
import libp2p/varint
import ./[mix_metrics, reply_connection, serialization, multiaddr]

import ./exit_connection
logScope:
  topics = "exit_layer"

type OnReplyDialer* =
  proc(surb: SURB, message: seq[byte]) {.async: (raises: [CancelledError]).}

## Callback type for reading responses from a destination connection
type destReadBehaviorCb* = proc(conn: Connection): Future[seq[byte]] {.
  async: (raises: [CancelledError, LPStreamError])
.}

## Wrapper for destination read behavior with metadata.
## When a callback uses length-prefixed reads (e.g., readLp), it strips the length prefix.
## Setting usesLengthPrefix=true tells the exit layer to restore the prefix in the reply,
## ensuring that application code can correctly call readLp() on the MixEntryConnection.
type DestReadBehavior* = object
  callback*: destReadBehaviorCb
  usesLengthPrefix*: bool

type ExitLayer* = object
  switch: Switch
  onReplyDialer: OnReplyDialer
  destReadBehaviors: TableRef[string, DestReadBehavior]
  surbHoldTime: Opt[Duration]
  countsHidden: bool

proc init*(
    T: typedesc[ExitLayer],
    switch: Switch,
    onReplyDialer: OnReplyDialer,
    destReadBehaviors: TableRef[string, DestReadBehavior],
    surbHoldTime: Opt[Duration] = Opt.none(Duration),
    countsHidden = false,
): T {.raises: [].} =
  ## surbHoldTime bounds how long received SURBs are held before the reply is
  ## sent; none holds them until the destination responds. `countsHidden` is
  ## `MixProtocol.countsHidden`.
  ExitLayer(
    switch: switch,
    onReplyDialer: onReplyDialer,
    destReadBehaviors: destReadBehaviors,
    surbHoldTime: surbHoldTime,
    countsHidden: countsHidden,
  )

proc untilSurbsExpire(self: ExitLayer, receivedAt: Moment): Duration {.raises: [].} =
  let holdTime = self.surbHoldTime.valueOr:
    return InfiniteDuration
  receivedAt + holdTime - Moment.now()

proc replyDialerCbFactory(self: ExitLayer): MixReplyDialer =
  return proc(
      surbs: seq[SURB], msg: sink seq[byte]
  ): Future[void] {.async: (raises: [CancelledError, LPStreamError]).} =
    let respFuts = surbs.mapIt(self.onReplyDialer(it, msg))
    defer:
      await noCancel allFutures(respFuts.mapIt(it.cancelAndWait()))
    await allFutures(respFuts)

proc reply(
    self: ExitLayer, surbs: seq[SURB], response: sink seq[byte], receivedAt: Moment
) {.async: (raises: [CancelledError]).} =
  if surbs.len == 0:
    return
  if self.untilSurbsExpire(receivedAt) == ZeroDuration:
    self.countsHidden.countError("ExitLayer", "SURB_EXPIRED"):
      debug "SURBs expired before the reply was sent"
    return

  let replyConn = MixReplyConnection.new(surbs, self.replyDialerCbFactory())
  defer:
    await replyConn.close()
  try:
    # response is `sink seq[byte]` and isn't read after this; move() lets
    # MixReplyConnection.write (also sink) take ownership without a copy.
    await replyConn.write(move(response))
  except LPStreamError as exc:
    self.countsHidden.countError("ExitLayer", "REPLY_FAILED"):
      error "could not reply", description = exc.msg

proc runHandler(
    self: ExitLayer, codec: string, message: seq[byte], surbs: seq[SURB]
) {.async: (raises: [CancelledError]).} =
  let receivedAt = Moment.now()
  let exitConn = MixExitConnection.new(message, surbs)
  defer:
    await exitConn.close()

  var hasHandler: bool = false
  for handler in self.switch.ms.handlers:
    if codec in handler.protos:
      try:
        hasHandler = true
        await handler.protocol.handler(exitConn, codec)
      except CancelledError as e:
        raise e
      except CatchableError as e:
        if not self.countsHidden:
          error "Error during execution of MixProtocol handler: ", err = e.msg

  if not hasHandler:
    if not self.countsHidden:
      error "Handler doesn't exist", codec = codec
    return

  let response = exitConn.getResponse()
  let unclaimedSurbs = exitConn.takeSURBs()
  if unclaimedSurbs.len != 0:
    await self.reply(unclaimedSurbs, response, receivedAt)

proc fwdRequest(
    self: ExitLayer,
    codec: string,
    message: sink seq[byte],
    destination: Hop,
    surbs: seq[SURB],
) {.async: (raises: [CancelledError]).} =
  # If dialing destination fails, no response is returned to
  # the sender, so, flow can just end here. Only log errors
  # for now
  # https://github.com/vacp2p/mix/issues/86

  let receivedAt = Moment.now()
  if destination == Hop():
    self.countsHidden.countError("Exit", "NO_DESTINATION"):
      error "no destination available"
    return

  let (destPeerId, destAddr) = destination.get().bytesToMultiAddr().valueOr:
      self.countsHidden.countError("Exit", "INVALID_DEST"):
        error "Failed to convert bytes to multiaddress", err = error
      return

  var response: seq[byte]
  try:
    let destConn = await self.switch.dial(destPeerId, @[destAddr], codec)
    defer:
      await destConn.close()
    # message is `sink seq[byte]` and isn't read after this; move() lets
    # MixExitConnection.write (also sink) take ownership without a copy.
    await destConn.write(move(message))

    if surbs.len != 0:
      if not self.destReadBehaviors.hasKey(codec):
        if not self.countsHidden:
          error "No destReadBehavior registered for codec", codec
        return

      var behavior: DestReadBehavior
      try:
        behavior = self.destReadBehaviors[codec]
      except KeyError:
        raiseAssert "checked with HasKey"

      let rawResponse =
        await behavior.callback(destConn).wait(self.untilSurbsExpire(receivedAt))

      # Add length prefix back only if the behavior callback uses length-prefixed reads
      # (e.g., readLp). This ensures that when application code calls readLp() on the
      # MixEntryConnection, it can correctly read the response.
      if behavior.usesLengthPrefix:
        let vbytes = PB.toBytes(rawResponse.len.uint64)
        response = newSeqUninit[byte](rawResponse.len + vbytes.len)
        response[0 ..< vbytes.len] = vbytes.toOpenArray()
        response[vbytes.len ..< response.len] = rawResponse
      else:
        response = rawResponse
  except LPStreamError as exc:
    self.countsHidden.countError("ExitLayer", "LPSTREAM_ERR"):
      error "Stream error while writing to next hop: ", err = exc.msg
    return
  except DialFailedError as exc:
    self.countsHidden.countError("ExitLayer", "DIAL_FAILED"):
      error "Failed to dial next hop: ", err = exc.msg
    return
  except AsyncTimeoutError:
    self.countsHidden.countError("ExitLayer", "SURB_EXPIRED"):
      debug "SURBs expired before the destination responded"
    return
  except CancelledError as exc:
    raise exc

  await self.reply(surbs, response, receivedAt)

proc onMessage*(
    self: ExitLayer,
    codec: string,
    message: seq[byte],
    destination: Hop,
    surbs: seq[SURB],
) {.async: (raises: [CancelledError]).} =
  if destination == Hop():
    if not self.countsHidden:
      trace "onMessage - exit is destination", codec
    await self.runHandler(codec, message, surbs)
  else:
    if not self.countsHidden:
      trace "onMessage - exit is not destination", codec
    await self.fwdRequest(codec, message, destination, surbs)
