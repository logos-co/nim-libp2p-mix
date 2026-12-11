# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## This module defines the spam protection interface for the Mix Protocol
## as specified in section 9.6 of the MIX protocol specification.
##
## Uses per-hop proof generation where each node generates fresh proofs for the next hop.

import chronos, results

type
  EpochChangeCallback* = proc(epoch: uint64) {.gcsafe, raises: [].}
    ## Callback invoked when the DoS protection mechanism detects an epoch transition.
    ## See Mix DoS Protection spec §8.2.3.

  ProofResult* = object ## Result of spam protection proof generation.
    proof*: seq[byte] ## Serialized proof bytes
    token*: seq[byte]
      ## Opaque token for proof slot tracking.
      ## Only meaningful to the concrete implementation.
      ## Mix can give it back with `reclaimProofToken`.

  MixMembershipState* {.pure.} = enum
    ## Whether this node can generate proofs, and so act as a mix node.
    Awaiting ## No usable membership yet. Spam protection starts here.
    Ready ## Proofs can be generated, up to `rateLimit` per epoch.
    Unusable
      ## Registration failed, or the membership expired, was erased or was slashed.

  MixMembership* = object
    state*: MixMembershipState
    rateLimit*: uint64 ## Proofs per epoch; positive when `Ready`.

  MembershipChangeCallback* = proc(membership: MixMembership) {.gcsafe, raises: [].}

  SpamProtection* = ref object of RootObj
    ## Abstract interface that spam protection mechanisms must implement
    ## to integrate with the Mix Protocol.
    ## Uses per-hop proof generation architecture.
    proofSize*: int
    epochDuration*: Duration
      ## Length of the epochs it announces; cover traffic paces itself by it.
    epochChangeCallbacks: seq[EpochChangeCallback]
    currentMembership: MixMembership
    membershipChangeCallbacks: seq[MembershipChangeCallback]

method generateProof*(
    self: SpamProtection, bindingData: seq[byte]
): Result[ProofResult, string] {.base, gcsafe, raises: [].} =
  ## Generate a spam protection proof bound to specific packet data.
  ##
  ## Parameters:
  ##   bindingData: For sender-generated proofs, this is the decrypted payload
  ##                the hop will see; for per-hop generation, the complete
  ##                outgoing Sphinx packet state.
  ##
  ## Returns:
  ##   ProofResult containing serialized proof bytes and an opaque token
  ##   for proof slot tracking.
  ##
  ## Requirements:
  ##   - Must produce proof with length == self.proofSize
  ##   - Mechanism manages its own runtime state independently
  ##
  ## Note: This base implementation should be overridden by concrete types.
  raiseAssert "generateProof must be implemented by concrete spam protection types"

method generateProofAsync*(
    self: SpamProtection, bindingData: seq[byte]
): Future[Result[ProofResult, string]] {.base, async: (raises: [CancelledError]).} =
  ## External proof providers may suspend without blocking the Mix event loop.
  ## Mix can cancel this call. A cancelled call returns no token.
  return self.generateProof(bindingData)

method generateProofAsync*(
    self: SpamProtection, bindingData: seq[byte], epoch: uint64
): Future[Result[ProofResult, string]] {.base, async: (raises: [CancelledError]).} =
  ## Epoch-aware proof providers should override this method. The default keeps
  ## existing providers compatible when their proofs do not bind an epoch.
  return await self.generateProofAsync(bindingData)

method precomputeCoverProofs*(self: SpamProtection): bool {.base, gcsafe, raises: [].} =
  ## Return true when cover proofs are safe to generate during packet
  ## precomputation. Providers with durable, non-reclaimable allocations must
  ## override this method and return false so proofs are generated at
  ## transmission. The default preserves existing provider behavior.
  true

method reclaimProofToken*(
    self: SpamProtection, token: seq[byte]
) {.base, gcsafe, raises: [].} =
  ## Return an opaque proof token for potential reuse.
  ## Called when the proof never left this node. Mix does not call it once a
  ## write may have started.
  ## The concrete implementation may reclaim internal resources (e.g., rate limit slots).
  ## Default: no-op.
  discard

method isProofTokenValid*(
    self: SpamProtection, token: seq[byte]
): bool {.base, gcsafe, raises: [].} =
  ## Check if a precomputed proof is still valid (e.g., its Merkle root
  ## is still in the acceptable window). Called before sending a prebuilt
  ## cover packet. If false, the packet should be discarded and rebuilt.
  ## Default: always valid.
  true

method verifyProof*(
    self: SpamProtection, encodedProofData: seq[byte], bindingData: seq[byte]
): Result[bool, string] {.base, gcsafe, raises: [].} =
  ## Validate that a proof is correct and properly bound to packet data.
  ##
  ## Parameters:
  ##   encodedProofData: Extracted from routing block (sender approach)
  ##                     or header field (per-hop approach)
  ##   bindingData: The packet-specific data against which proof is verified
  ##
  ## Returns:
  ##   Boolean indicating validity wrapped in Result.
  ##
  ## Requirements:
  ##   - Must handle malformed inputs gracefully, returning false
  ##   - Must atomically update internal state on successful verification
  ##   - Must manage state cleanup independently
  ##
  ## Note: This base implementation should be overridden by concrete types.
  raiseAssert "verifyProof must be implemented by concrete spam protection types"

method verifyProofAsync*(
    self: SpamProtection, encodedProofData: seq[byte], bindingData: seq[byte]
): Future[Result[bool, string]] {.base, async: (raises: [CancelledError]).} =
  return self.verifyProof(encodedProofData, bindingData)

method registerOnEpochChange*(
    self: SpamProtection, cb: EpochChangeCallback
) {.base, gcsafe, raises: [].} =
  self.epochChangeCallbacks.add(cb)

proc notifyEpochChange*(self: SpamProtection, epoch: uint64) {.raises: [].} =
  ## Fire all registered epoch change callbacks.
  for cb in self.epochChangeCallbacks:
    cb(epoch)

func membership*(self: SpamProtection): MixMembership =
  self.currentMembership

proc registerOnMembershipChange*(
    self: SpamProtection, cb: MembershipChangeCallback
) {.raises: [].} =
  self.membershipChangeCallbacks.add(cb)

proc setMembership*(self: SpamProtection, membership: MixMembership) {.raises: [].} =
  ## Records this node's membership and, when it changed, tells the callbacks.
  doAssert membership.state != MixMembershipState.Ready or membership.rateLimit > 0,
    "a Ready membership needs a rate limit"
  if membership == self.currentMembership:
    return
  self.currentMembership = membership
  # A copy: a callback may register another.
  let callbacks = self.membershipChangeCallbacks
  for cb in callbacks:
    cb(membership)

# Note: To disable spam protection, pass nil as the spamProtection parameter
# when initializing MixProtocol. No no-op implementation is needed.

# Integration helpers for per-hop spam protection
#
# Packet Structure (on wire): [Sphinx Packet: 4608 bytes][Sigma: proofSize bytes]
#
# The sigma (σ) field is appended after the Sphinx packet and contains the
# spam protection proof. This approach:
# - Keeps Sphinx packet structure unchanged (α|β|γ|δ)
# - Allows simple append/strip operations at each hop
# - Each hop: strips old proof, processes Sphinx, appends fresh proof
# - Total wire size: 4608 + proofSize bytes

proc extractProofFromPacket*(
    packetWithProof: var seq[byte], spamProtection: SpamProtection
): Result[(seq[byte], seq[byte]), string] =
  ## Extract spam protection proof from end of packet and return both
  ## the Sphinx packet (without proof) and the extracted proof.
  ## This is called by intermediary nodes before Sphinx decryption.
  ##
  ## Zero-copy optimization: Takes ownership of the input packet via `var`,
  ## truncates it to remove the proof, and only copies the small proof data.
  ## This avoids copying the large (4608 byte) Sphinx packet.
  ##
  ## Returns: (sphinxPacket, proof)
  let proofSize = spamProtection.proofSize
  if proofSize == 0:
    return ok((packetWithProof, newSeq[byte](0)))

  if packetWithProof.len < proofSize:
    return err("Packet too small to contain proof")

  # Copy only the small proof data from the end using slice
  let proofStartIdx = packetWithProof.len - proofSize
  let proofBytes = packetWithProof[proofStartIdx ..< packetWithProof.len]

  # Truncate the packet in-place to remove proof (zero-copy for Sphinx packet)
  packetWithProof.setLen(proofStartIdx)

  ok((packetWithProof, proofBytes))

proc appendProofToPacket*(
    sphinxPacket: seq[byte], proof: seq[byte]
): Result[seq[byte], string] =
  ## Append spam protection proof to end of Sphinx packet.
  ## This is called when generating fresh proof for next hop.
  ##
  ## Returns: Complete packet with proof appended
  if proof.len == 0:
    return ok(sphinxPacket)

  ok(sphinxPacket & proof)
