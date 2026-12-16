# PIV setup and recovery on older YubiKeys

## Observed defect (before firmware 5.4.3)

On tested YubiKey firmware **5.2.4** (YubiKey 5 NFC) and **5.4.2** (YubiKey 5C Nano FIPS),
replacing an earlier-created PIV data object (`PUT DATA`) could leave it missing when a
later-created object exceeded **2,805 content bytes**. Deletion of the earlier-created object
also failed on `5.2.4`. The same writes passed on tested firmware **5.4.3** (YubiKey 5C Nano FIPS).

This brackets the observed fix between adjacent patch releases (`5.4.2` vs `5.4.3`) on the
5C Nano FIPS. It does not date when the defect was introduced, qualify every model, or establish
results for untested firmware (including `5.3.x`). Lugh conservatively stages writes on all
**firmware before 5.4.3** ([`needsSetupObjectStaging`](../internal/agent/setup_backup.go)).

Note: this application-object write defect (`PUT DATA` followed by `GET DATA` returning `6A82`)
is unrelated to the separate documented **5.3** boundary for `GET METADATA`
([`supportsKeyInfo`](../internal/agent/main.go)). On `4.3–5.2.x`, Lugh falls back to verified
slot attestation ([`splitKeyInfo`](../internal/agent/attestation.go)) for managed keys; firmware
`5.3–5.4.2` supports `GET METADATA` directly and is conservatively staged (object loss was observed
on 5.4.2; 5.3.x is untested).

### Known behavior and minimal reproduction

On an isolated, reset PIV fixture after management authentication, these public dummy-data writes
reproduce the failure. The tags can contain real data on a populated card; this is not a repair recipe.

```text
A = 0x5FA19A
B = 0x5FC10A
PUT_DATA(A, public_bytes(227))   # create A first
PUT_DATA(B, public_bytes(2806))  # create the large neighbor second
PUT_DATA(A, public_bytes(195))   # replace A: transport failure
```

* **Threshold and units:** Sizes are object-content bytes, excluding the object selector and outer
  `0x53` TLV (not APDU or necessarily certificate DER lengths). With `B` at **2,805** bytes the
  replacement passed; at **2,806** bytes it failed and erased `A`.
* **Allocation order, not tag order:** Creating `B` (2,806 bytes) *before* `A` passes with identical
  tags, contents, total volume, and final write request. "Later" means created later in allocation
  order, not numerically higher tag.
* **Other controls:** On `5.2.4`, changing `B`'s tag did not prevent failure, whereas splitting `B`'s
  contents across smaller objects did. Identical rewrites and deletion of `A` could also fail.
  The boundary reproduced with both short/chained and extended APDUs.
* **Effect on Lugh enrollments:** An ML-DSA-87/P-384 hybrid certificate object is ~2,885 bytes
  (above 2,805), so creating a pending enrollment root (`0x5FA200`), writing hybrid certificates,
  and then replacing `0x5FA200` to publish triggers the defect and leaves the root (`0x5FA200`)
  missing while slot data, certificates, and public shards remain intact.
* **Transport errors vs fresh readback:** The failing write surfaced as a host PC/SC transport error
  (`SCARD_E_NOT_TRANSACTED` (`0x80100016`) on `5.2.4`; `SCARD_E_READER_UNAVAILABLE` (`0x80100017`)
  on `5.4.2`, sometimes with USB re-enumeration on the same port without manual replug). Host PC/SC
  errors alone cannot show whether the card committed the write; a fresh session returning PIV status
  `6A82` (object not found) for the replaced object while neighboring objects retain their bytes is
  what distinguishes object loss from a transient reader or lost-reply error. Neither re-enumeration
  nor transport errors prove a firmware crash or identify an internal allocator bug. A separate
  reader re-registration failure can prevent reconnecting after USB re-enumeration without explaining
  the missing object.
* **Diagnosing an affected card:** Capture `lugh -storage` and `lugh -dump` first (and optionally
  check `0x5FA200` independently with `ykman piv objects export 5fa200 /dev/null`) to distinguish
  object-not-found from an access or reader error. Note that `lugh -storage` reports scanned content
  bytes as a lower bound, not free space or proof that private keys or sealed seeds are intact. Do
  not reset PIV or rerun setup merely to reproduce a refusal.

## Setup and staging

Setup owns cleanup and recovery on affected firmware ([`setup_objects.go`](../internal/agent/setup_objects.go)).
It saves the necessary objects and operation state before destructive changes, drains oversized
objects before removing an existing root, keeps the pending root in the setup view rather than on
the card, completes small-object updates, recreates large final objects in a canonical order, and
creates the final manifest once without performing the failing replacement. It verifies final card
contents and key bindings before completing. It does not export PIV private keys.

In tested known-order staging, large objects were removed newest first and restored as fresh creates
oldest first. Numeric tag order is not allocation order. Inventory can recover contents, but not physical
allocation order; even matching bytes cannot prove another application has not rearranged allocations
since an order was recorded.

The first normalization of unknown order may itself trigger the defect while removing oversized objects.
When a delete fails on the transport during drain, setup attempts a bounded in-process reconnect (up to 5
seconds) to the same serial and firmware, re-verifies PIN and all tracked objects/controls, and continues
automatically only if the card confirms that the target object is now absent.

In-process reconnect cannot cover every failure mode—for example, a wedged PC/SC reader after USB
re-enumeration, a non-progressing command, or an interruption outside drain. If setup still crashes or
fails, replug the YubiKey if needed and simply rerun `lugh -setup` to resume manually (more than one
manual resume may be required). Recovery uses the saved snapshot and actual card state; it does not assume
that a command failed merely because its response was lost. Unexpected or partial contents and repeated
lack of progress stop recovery with the snapshot intact. Normalization is not a failure-free
allocation-order discovery API.

### Foreign PIV inventory

Setup first runs a fast known-object check covering agent-related tags (original upstream P-256
enrollment, supported slot certificates and C2SP data, enrollment metadata, allocation order, and
required shared objects):

* **Foreign PIV data found** (such as an unselected slot certificate, an unowned or unrecognized C2SP
  entry, or a foreign tag recorded in allocation-order metadata): setup does not ask whether other
  applications were used. Because another PIV application may also have written oversized objects at
  unknown tags, setup reports the foreign data and asks once (**default-No**) to run the full scan of
  all 65,536 writable IDs in `0x5F0000`–`0x5FFFFF` (estimated at about 60 seconds, not a timeout).
  Declining stops before backup or staging.
* **Fresh, create-only enrollment** (empty destinations and no existing enrollment metadata, large
  objects, or foreign-data evidence): setup skips the shuffling question and full scan. It still saves
  recovery checkpoints and publishes large certificates and the final root last. Adding an identity to
  a populated card can rewrite metadata, so an Add is not necessarily create-only.
* **Other shuffling with no detected foreign data:** setup asks a **default-No** question about other
  applications' PIV use (the ~60-second full scan estimate is not a timeout):
  * **No or empty:** reuse the known-object inventory. This assumes no other PIV data exists outside
    those tags; it does not prove that none exists.
  * **Yes:** scan all 65,536 writable IDs in `0x5F0000`–`0x5FFFFF`, including foreign and protected
    objects, and preserve foreign contents exactly. An unreadable or access-denied object is not treated
    as absent.

The chosen scope applies to the pending operation and is reused for recovery, not cached for future
setups. FIDO2, OTP, OATH, or OpenPGP use alone does not require a PIV scan. Healthy runtime, unaffected
firmware, and no-op setup do not perform this scan or ask the question.

The scan covers mutable application objects, not every GET DATA ID. Discovery (`0x7E`) and BITGT
(`0x7F61`) are read-only metadata and are not mutable oversized objects requiring staging.

### Write and restoration limit

The current PIV driver's write API accepts at most **3,052 content bytes**. Setup refuses an inventoried
object above that limit before backup/export, staging, or key generation because it cannot safely restore
it. Replacement bytes and saved recovery objects are checked too; data is never truncated. This is an API
limit, not a claim that firmware cannot store larger objects.

## Recovery

Affected-firmware setup uses `~/.ssh/lugh-piv-objects-<serial>`. If setup
crashes, fails, or is interrupted, replug the YubiKey if needed and simply run
`lugh -setup` again with the **same YubiKey on the same computer** to resume
manually. Do not reset PIV or delete the recovery file; retain it until setup
and recovery complete. Avoid changing the card with other PIV applications
while recovery is pending.

If an older setup left **owned hybrid seeds but no recovery file or public
manifest**, rerun setup with the original, complete configuration. Setup must
account for every owned seed on affected firmware and authenticate the hybrid
identities against their certificates and live slot keys. It also preserves matching configured
standalone P-384 slots and prompts before excluding an omitted slot holding an unsigned P-384
certificate matching Lugh's format. It reuses matching public shards or selects another bank,
then creates the missing manifest. It refuses a repair requiring key generation, replacement or
removal. It does not stage or rewrite certificates, seeds, Iris or credentials. If setup proposes
key changes instead of metadata recovery, stop.

The private recovery file contains the originals, intended results, and intent needed for the pending
operation, not every object inspected. It is saved durably before destructive operations; an unresolved
snapshot is not replaced with a new snapshot of a partially changed card. Protected-object inspection
alone does not authorize export.

Setup checks the file before ordinary enrollment loading and completes the saved operation before
interpreting an edited configuration. It validates the card, objects, controls, and expected hardware
keys before resuming. A malformed file, wrong or reset card, unexpected object bytes, or key mismatch
stops recovery and retains the file.

If a recorded replacement hardware key is present, recovery rolls forward with
its saved seed and correct certificate/binding. An old object snapshot cannot
restore a replaced private key. If key generation may have completed before its
result was recorded, setup can offer an explicit **default-No** choice to adopt
the existing key after checking its algorithm, policies, and other controls.
Approval is an operator attribution, not proof of which process generated it;
declining or unavailable confirmation stops with the file intact.

Setup removes the file only after verifying final objects and key bindings by reading the card. If removal
fails, it reports the error; a later setup verifies the completed state without replaying old writes.
Unrelated imported-key objects can be preserved byte-for-byte without claiming cryptographic verification
of their private keys; certificate equality alone is not proof.

Healthy runtime does not check the file during startup, listing, signing, or decryption. On affected
firmware, an inconsistency error may inspect it to provide the rerun instruction. Firmware outside the
workaround policy does not use this file. Storage is bounded by current live data and one current recovery
file, plus its atomic-save temporary replacement, rather than a history of rekeys.

## Shared Iris sealing key

The [C2SP piv-data specification](https://github.com/C2SP/C2SP/blob/deaefb51e21f85c1ba769f423e1fcaf967602b9e/piv-data.md#sealing-key-storage)
defines one 32-byte sealing key shared across the PIV applet's C2SP entries,
stored in PIN-protected Iris (`0x5FC121`). Ordinary Iris is 36 content bytes and
does not grow with rekeys. The key **must not be replaced without resetting the
whole PIV applet**; reserved fields and unrecognized entries must be preserved.

Ordinary rekey, cleanup, and recovery reuse the identical key without rewriting or routinely exporting
Iris. Sealed entries remain ciphertext in backups. Pending PIN-protected seeds are saved in recoverable
encrypted form using the on-card key; recovery asks for the PIN and rereads it. PIN-never identities
retain their plaintext storage semantics.

Iris can exceptionally be enlarged by other fields enough to require staging. Before exporting it or
starting destructive staging, setup explains its size, the backup path, and that the recovery file will
contain the shared sealing key. Access to that file can compromise the protection of sealed PQ material.
Setup requires **explicit, informed, default-No approval**; declining, EOF, or no interactive terminal
stops before export or mutation.

Approval applies only to that object, card, and pending operation. During recovery the file remains
sensitive until successful completion. Setup preserves the identical key and all unknown fields and never
generates a replacement for temporarily absent Iris. The ordinary need for a recovery file does not
itself authorize Iris export.