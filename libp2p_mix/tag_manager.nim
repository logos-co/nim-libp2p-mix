# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Tag Manager for Mix Protocol Replay Protection
##
## Uses TimedCache with refreshOnPut=false to ensure first-seen time is preserved
## (important for replay protection where extending expiry on re-add would be a vulnerability).

import chronicles, chronos
import ./timedcache
import libp2p/utils/heartbeat

logScope:
  topics = "tag_manager"

const
  DefaultTagTTL* = chronos.hours(1)
  DefaultPurgeInterval* = chronos.minutes(5)
  DefaultMaxTags* = 1_000_000

type
  ## Tag is H(s) as per spec Section 8.6.1 Step 2
  Tag* = array[32, byte]

  TagInsertStatus* = enum
    TagAdded
    TagAlreadyPresent
    TagCacheFull

  TagManager* = ref object
    cache: TimedCache[Tag]
    tagTTL: Duration
    maxTags: int
    purgeInterval: Duration
    purgeLoop: Future[void]
    capacityWarningEmitted: bool
    countsHidden: bool

proc len*(tm: TagManager): int {.inline.} =
  ## Returns the number of tags currently stored.
  tm.cache.len

func tagTTL*(tm: TagManager): Duration {.inline.} =
  ## Exposed so callers can assert TTL orderings against other caches
  ## (SURB credentials must expire no later than the replay tag that
  ## protects the same reply).
  tm.tagTTL

proc hideCounts*(tm: TagManager) {.raises: [].} =
  ## Stops logging the number of tags, which is the number of packets received,
  ## as `MixProtocol.countsHidden` describes.
  tm.countsHidden = true

proc purgeExpiredTags*(tm: TagManager, now: Moment = Moment.now()): int =
  ## Remove tags that have expired.
  ## Returns the number of tags purged.
  let before = tm.cache.len
  tm.cache.expire(now)
  let purged = before - tm.cache.len
  if purged > 0:
    tm.capacityWarningEmitted = false
  purged

proc purgeLoopProc(tm: TagManager) {.async: (raises: [CancelledError]).} =
  ## Periodically purges expired tags using the heartbeat pattern.
  heartbeat "Tag purge", tm.purgeInterval, sleepFirst = true:
    let purged = tm.purgeExpiredTags()
    if purged > 0 and not tm.countsHidden:
      trace "Purged expired replay tags", count = purged, remaining = tm.len

proc start*(tm: TagManager) =
  ## Start the background purge loop.
  if tm.purgeLoop.isNil or tm.purgeLoop.finished:
    tm.purgeLoop = tm.purgeLoopProc()

proc stop*(tm: TagManager) {.async: (raises: []).} =
  ## Stop the background purge loop and wait for it to finish.
  if not tm.purgeLoop.isNil:
    await tm.purgeLoop.cancelAndWait()

proc stopSoon*(tm: TagManager) =
  ## Stop the background purge loop without waiting.
  ## Use this in non-async contexts or when immediate return is needed.
  if not tm.purgeLoop.isNil:
    tm.purgeLoop.cancelSoon()

proc new*(
    T: typedesc[TagManager],
    tagTTL: Duration = DefaultTagTTL,
    purgeInterval: Duration = DefaultPurgeInterval,
    autoStart: bool = true,
    maxTags: int = DefaultMaxTags,
): T =
  let tm = T(
    cache:
      TimedCache[Tag].init(timeout = tagTTL, maxSize = maxTags, refreshOnPut = false),
    tagTTL: tagTTL,
    maxTags: maxTags,
    purgeInterval: purgeInterval,
  )
  if autoStart:
    tm.start()
  tm

proc tryAddTag*(
    tm: TagManager, tag: Tag, now: Moment = Moment.now()
): TagInsertStatus {.raises: [].} =
  ## Add a tag and report whether it was added, already present, or rejected.
  tm.cache.expire(now)
  if tag in tm.cache:
    return TagAlreadyPresent
  if tm.maxTags > 0 and tm.cache.len >= tm.maxTags:
    if not tm.capacityWarningEmitted:
      warn "Replay tag cache is full; rejecting new tags", maxTags = tm.maxTags
      tm.capacityWarningEmitted = true
    return TagCacheFull
  tm.capacityWarningEmitted = false
  discard tm.cache.put(tag, now)
  TagAdded

proc addTag*(tm: TagManager, tag: Tag, now: Moment = Moment.now()) {.raises: [].} =
  ## Add a tag if it is absent and the cache has capacity.
  ## Re-adding a tag does not refresh its expiry.
  discard tm.tryAddTag(tag, now)

proc isTagSeen*(tm: TagManager, tag: Tag): bool {.inline.} =
  ## Check if a tag has been seen (and hasn't expired).
  tag in tm.cache

proc checkAndAddTag*(
    tm: TagManager, tag: Tag, now: Moment = Moment.now()
): bool {.raises: [].} =
  ## Atomically check if a tag exists and add it if not.
  ## Returns true if the tag was already present or the cache is full, and false
  ## if newly added. Treating capacity as seen preserves replay protection.
  ## This prevents race conditions in concurrent replay detection.
  tm.tryAddTag(tag, now) != TagAdded

proc removeTag*(tm: TagManager, tag: Tag) =
  ## Remove a specific tag.
  discard tm.cache.del(tag)
  tm.capacityWarningEmitted = false

proc clearTags*(tm: TagManager) =
  ## Remove all tags.
  tm.cache = TimedCache[Tag].init(
    timeout = tm.tagTTL, maxSize = tm.maxTags, refreshOnPut = false
  )
  tm.capacityWarningEmitted = false
