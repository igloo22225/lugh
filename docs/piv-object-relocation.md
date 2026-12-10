# PIV object relocation and setup recovery

## Observed defect

On one YubiKey 5 NFC running firmware **5.2.4**, replacing or deleting an
earlier-created PIV data object can remove that object and then fail when a
later-created object exceeds **2,805 content bytes**. The results strongly
support a device-side stored-object relocation defect, with firmware the leading
explanation; they do not establish the internal mechanism.

Setup uses **firmware before 5.3** as a conservative workaround boundary. The
threshold was measured on 5.2.4: neither all older firmware nor a fix in 5.3
has been established.

### Minimal reproduction

On an isolated, reset PIV fixture after management authentication, these public dummy-data writes
reproduce the failure. The tags can contain real data on a populated card; this is not a repair recipe.

```text
A = 0x5FA19A
B = 0x5FC10A
PUT_DATA(A, public_bytes(227))   # create A first
PUT_DATA(B, public_bytes(2806))  # create the large neighbor second
PUT_DATA(A, public_bytes(195))   # replace A: transport failure
```

The last write reports `SCARD_E_NOT_TRANSACTED` (`0x80100016`). A fresh session finds A absent
and B unchanged. Sizes are object-content bytes, excluding the object selector and outer `0x53` TLV,
not APDU or necessarily certificate DER lengths. With B at 2,805 bytes the update passed; creating B
before A also passed. Changing B's tag did not remove the failure, while splitting its contents among
smaller objects did. Identical rewrites and deletion of A could also fail.

An ML-DSA-87/P-384 certificate object measured 2,885 bytes, so a much smaller seed or metadata update
can trigger the problem. Allocation order and the existing large neighbor matter, not just the current write.

The boundary reproduced through both short/chained and extended APDUs. The allocation-order controls
and absent-target/intact-neighbor readback favor a device-side defect, but do not prove a firmware crash
or exclude residual protocol state. A separate reader re-registration failure can prevent reconnecting
after USB re-enumeration without explaining the missing object.

## Setup and staging

Setup owns cleanup and recovery on affected firmware. It saves the necessary objects and operation
state before destructive changes, stages oversized objects out, completes small-object updates, and
recreates large final objects in a canonical order before publishing the final manifest. It verifies
final card contents and key bindings before completing. It does not export PIV private keys.

In tested known-order staging, large objects were removed newest first and restored as fresh creates
oldest first. Numeric tag order is not allocation order. Inventory can recover contents, but not physical
allocation order; even matching bytes cannot prove another application has not rearranged allocations
since an order was recorded.

The first normalization of unknown order may itself trigger the defect and require a fresh setup
invocation. Recovery uses the saved snapshot and actual card state; it does not assume that a command
failed merely because its response was lost. Unexpected or partial contents and repeated lack of progress
stop recovery with the snapshot intact. Normalization is not a failure-free allocation-order discovery
API.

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

Affected-firmware setup uses `~/.ssh/yubikey-piv-objects-<serial>`. If setup
fails or is interrupted, run `yubikey-agent -setup` again with the **same
YubiKey on the same computer**. Do not reset PIV or delete the recovery file;
retain it until setup and recovery complete. Avoid changing the card with other
PIV applications while recovery is pending.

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

## Qualification and compatibility

The exact boundary and normalization tests used one affected 5.2.4 physical key on a USB-forwarded Linux
arm64 VM. Earlier macOS and native-Linux failures are supporting context, not repetitions of the same
boundary test on every host. Integrated enrollment, rekey, and process-interruption recovery were also
checked on that device with PIN-once/touch-never identities. Both hardware-enabled and default software
builds were exercised; hybrids on this older device were software-backed, not native PQ operations.

Qualification does not cover every touch policy, other reader stacks, physical power cuts, torn flash
writes, arbitrary corruption or concurrent writers, full-capacity cards, or more than three oversized
objects. Client process interruption is not a physical power cut. The exceptional oversized-Iris export
path was not hardware-qualified.

Legacy-agent compatibility covers the original upstream P-256-only agent, not experimental fixed,
journal, or garbage-collection layouts. Foreign PIV objects and unknown C2SP entries must still be
preserved. Setup owns cleanup of recognized obsolete agent metadata; foreign objects and unused PIV
private keys are not garbage. The standalone `-collect-garbage` command has been removed.
