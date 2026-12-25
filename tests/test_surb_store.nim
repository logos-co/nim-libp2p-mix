# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, metrics
import
  libp2p_mix/
    [curve25519, delay, mix_metrics, serialization, sphinx, surb_store, tag_manager]
import ./tools/[crypto, unittest]

proc makeId(seed: int): SURBIdentifier =
  for i in 0 ..< result.len:
    result[i] = byte((seed * 7 + i) mod 256)

proc makeCreds(igroup: SURBIdentifierGroup): ConnCreds =
  ConnCreds(
    igroup: igroup,
    incoming: newAsyncQueue[seq[byte]](),
    credential: default(ReplyCredential),
  )

suite "SURB Store":
  var store: SurbStore
  let base = Moment.init(0, Millisecond)

  setup:
    # autoStart=false keeps the purge loop out of these synchronous tests
    store = SurbStore.new(ttl = chronos.minutes(30), autoStart = false)

  teardown:
    store.clear()

  test "add, get and release":
    let igroup = store.newGroup(base)
    let id = makeId(1)

    check store.len == 0
    check store.get(id, base).isNone()

    check store.add(id, makeCreds(igroup), base).isOk()
    check store.len == 1
    check store.get(id, base).isSome()

    store.release(igroup)
    check store.len == 0
    check store.get(id, base).isNone()

  test "release evicts every member of the group":
    let igroup = store.newGroup(base)
    for i in 0 .. 3:
      check store.add(makeId(i), makeCreds(igroup), base).isOk()
    check store.len == 4

    # Closing a send releases all blocks that have not received a reply.
    let creds = store.get(makeId(0), base).valueOr:
      raiseAssert "just added"
    store.release(creds.igroup)

    check store.len == 0
    for i in 0 .. 3:
      check store.get(makeId(i), base).isNone()

  test "consuming a reply preserves sibling blocks and rejects reuse":
    let group = store.newGroup(base)
    for i in 0 .. 2:
      check store.add(makeId(i), makeCreds(group), base).isOk()

    store.release(makeId(0))
    check store.get(makeId(0), base).isNone()
    check store.get(makeId(1), base).isSome()
    check store.get(makeId(2), base).isSome()
    check store.len == 2

    store.release(makeId(0))
    check store.len == 2
    store.release(makeId(1))
    check store.get(makeId(1), base).isNone()
    check store.get(makeId(2), base).isSome()

    store.release(group)
    check store.len == 0
    check store.get(makeId(2), base).isNone()

  test "release is idempotent":
    let igroup = store.newGroup(base)
    check store.add(makeId(1), makeCreds(igroup), base).isOk()

    store.release(igroup)
    store.release(igroup)
    check store.len == 0

    # And after expiry has already removed the entries
    let expired = store.newGroup(base)
    check store.add(makeId(2), makeCreds(expired), base).isOk()
    discard store.purgeExpired(base + chronos.minutes(31))
    store.release(expired)
    check store.len == 0

  test "get hides expired entries before any sweep runs":
    let igroup = store.newGroup(base)
    let id = makeId(1)
    check store.add(id, makeCreds(igroup), base).isOk()

    let justBefore = base + chronos.minutes(30) - chronos.milliseconds(1)
    check store.get(id, justBefore).isSome()

    # Expired but not yet swept: still resident, but invisible to lookups.
    let after = base + chronos.minutes(30)
    check store.get(id, after).isNone()
    check store.len == 1

  test "all members of a group expire together":
    let igroup = store.newGroup(base)
    for i in 0 .. 4:
      check store.add(makeId(i), makeCreds(igroup), base).isOk()

    check store.purgeExpired(base + chronos.minutes(29)) == 0
    check store.len == 5

    check store.purgeExpired(base + chronos.minutes(30)) == 5
    check store.len == 0

  test "wiping credentials makes their reply keys unrecoverable":
    let
      id = makeId(1)
      (privateKey, publicKey) = generateKeyPair().expect("key pair")
      hop = Hop.init(newSeq[byte](AddrSize))
    var created =
      createSURB([publicKey], [NoDelay], [hop], id, rng()).expectMove("SURB")
    var message = newSeq[byte](MessageSize)
    message[0] = 42
    var tags = TagManager.new(autoStart = false)
    let packet = processSphinxPacket(useSURB(created.surb, message), privateKey, tags)
      .expect("process reply")
    require packet.status == Reply
    let reply = RawSurbReply(identifier: id, encryptedPayload: packet.delta_prime)
    var creds = ConnCreds(credential: move(created.credential))

    require recoverSphinxReply(creds.credential, reply).get() == message
    creds.wipe()
    check recoverSphinxReply(creds.credential, reply).isErr

  test "a group expires by the soonest deadline it is given":
    let igroup = store.newGroup(base)
    igroup.expireBy(base + chronos.minutes(10))
    igroup.expireBy(base + chronos.hours(1))
    check igroup.expiresAt == base + chronos.minutes(10)

  test "purge only removes groups past their own deadline":
    let old = store.newGroup(base)
    check store.add(makeId(1), makeCreds(old), base).isOk()

    let fresh = store.newGroup(base + chronos.minutes(20))
    check store.add(makeId(2), makeCreds(fresh), base).isOk()

    check store.purgeExpired(base + chronos.minutes(31)) == 1
    check store.len == 1
    check store.get(makeId(2), base + chronos.minutes(31)).isSome()

  test "at capacity, add is rejected rather than evicting a live group":
    let small = SurbStore.new(maxCreds = 4, autoStart = false)
    defer:
      small.clear()

    let igroup = small.newGroup(base)
    for i in 0 .. 3:
      check small.add(makeId(i), makeCreds(igroup), base).isOk()
    check small.len == 4

    let rejected = small.add(makeId(99), makeCreds(small.newGroup(base)), base)
    check rejected.isErr()

    # The existing group is untouched: rejecting the new send is preferable to
    # destroying credentials for a request already in flight.
    check small.len == 4
    for i in 0 .. 3:
      check small.get(makeId(i), base).isSome()

  test "capacity is reclaimed once the resident group expires":
    let small = SurbStore.new(maxCreds = 2, autoStart = false)
    defer:
      small.clear()

    let igroup = small.newGroup(base)
    check small.add(makeId(1), makeCreds(igroup), base).isOk()
    check small.add(makeId(2), makeCreds(igroup), base).isOk()
    check small.add(makeId(3), makeCreds(small.newGroup(base)), base).isErr()

    # add() sweeps before rejecting, so a later attempt succeeds on its own.
    let later = base + chronos.minutes(31)
    check small.add(makeId(3), makeCreds(small.newGroup(later)), later).isOk()
    check small.len == 1

  test "sweeps stay amortised across many inserts":
    let igroup = store.newGroup(base)
    for i in 0 ..< 20_000:
      check store.add(makeId(i), makeCreds(igroup), base).isOk()

    # Doubling the threshold after each sweep keeps this logarithmic; a
    # per-insert sweep would be ~20_000.
    check store.sweepCount < 32

  for scenario in [false, true]:
    let hidden = scenario
    test "a store updates its metrics unless it hides its counts, hidden=" & $hidden:
      if hidden:
        store.hideCounts()
      let active = mix_surb_creds_active.value()
      defer:
        mix_surb_creds_active.set(active)
      mix_surb_creds_active.set(-1)
      let expired = mix_surb_creds_expired.value()
      let rejected = mix_surb_creds_rejected.value()

      let small =
        SurbStore.new(ttl = chronos.minutes(30), maxCreds = 1, autoStart = false)
      if hidden:
        small.hideCounts()
      let firstGroup = small.newGroup(base)
      small.add(makeId(1), makeCreds(firstGroup), base).expect("first credential fits")
      check small.add(makeId(2), makeCreds(small.newGroup(base)), base).isErr()
      small.clear()

      let igroup = store.newGroup(base)
      store.add(makeId(3), makeCreds(igroup), base).expect("credential fits")
      check store.purgeExpired(base + chronos.hours(1)) == 1
      let counted = (if hidden: 0.0 else: 1.0)
      check:
        mix_surb_creds_active.value() == (if hidden: -1.0 else: 0.0)
        mix_surb_creds_expired.value() == expired + counted
        mix_surb_creds_rejected.value() == rejected + counted

  test "clear drops everything":
    let igroup = store.newGroup(base)
    for i in 0 .. 2:
      check store.add(makeId(i), makeCreds(igroup), base).isOk()

    store.clear()
    check store.len == 0
    check store.get(makeId(0), base).isNone()

  test "ttl is rejected when not positive":
    expect Defect:
      discard SurbStore.new(ttl = ZeroDuration, autoStart = false)

  test "maxCreds is rejected when not positive":
    expect Defect:
      discard SurbStore.new(maxCreds = 0, autoStart = false)
