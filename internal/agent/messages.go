package agent

// Command-line help and validation.
const cliUsageIntro = `Usage of lugh:

  Configuration:
	Setup, dump, the agent, and offline verification use
	$XDG_CONFIG_HOME/lugh/config.yaml if present. If XDG_CONFIG_HOME
	is unset, empty, or relative, the path is $HOME/.config/lugh/config.yaml.
	Use -config FILE to require a specific file or -config= to use none.
	Storage and PIV reset do not read config or accept -config.
	The examples below assume no default file.

  Setup:
	lugh -setup
		Provision PQ signing on a fresh supported token; KEM requires explicit YAML configuration.
`

const cliUsageDetails = `
	lugh -setup -config CONFIG
		Provision the identities defined in the config file.

  Dump:
	lugh -dump
		Show all public keys in the layout saved on the connected YubiKey
		(the Authentication slot on legacy or unprovisioned keys).

	lugh -dump -config CONFIG
		Show public keys for identities in the config file. If
		attestation is enabled in the config, attestation strings
		are printed alongside each key.

  PIV storage:
	lugh -storage
		Show per-key and shared PIV storage (firmware below 6).
		Prompts for the PIV PIN if needed to count protected objects.

  Verify attestations offline:
	lugh -config CONFIG -verify-attestation PAIRS -public-keys KEYS
		Check certificate pairs against OpenSSH public keys, one entry per line.
		Requires attestation: true in CONFIG. Does not check a trusted root.

  Agent:
	lugh -l PATH
		Run the saved enrollment (default socket: PATH).

	lugh -l PATH -config CONFIG
		Run one socket per identity; paired classical slots are components only.
		PATH is used as a base: each named identity
		produces PATH-<name> (e.g. -l /tmp/agent.sock with an identity
		named "main" creates /tmp/agent.sock-main). Use name: ""
		for PATH itself; omitting name uses the slot name.

  Quiet:
	lugh -q

		(Darwin only) don't beep on press notifications.

  Slots:
	Authentication     9a   (default when no config is provided)
	Signature          9c
	KeyManagement      9d
	CardAuthentication 9e
	Retired            82-95 (hex; use the ID in config)

`

const (
	cliHelpSocket     = "agent: path of the UNIX socket to listen on"
	cliHelpConfig     = "path to YAML config file (empty disables discovery)"
	cliHelpReset      = "setup: reset the PIV applet"
	cliHelpSetup      = "setup: configure a new YubiKey"
	cliHelpDump       = "dump: show all public keys on the connected YubiKey"
	cliHelpStorage    = "storage: show stored PIV bytes per key (firmware below 6)"
	cliHelpVerify     = "verify: path to attestation certificate pairs"
	cliHelpPublicKeys = "verify: path to OpenSSH public keys"
	cliHelpQuiet      = "quiet: Don't send beep on alert."

	cliStorageConflict        = "-storage cannot be combined with setup, dump, agent, config, or attestation verification options"
	cliVerifyNeedsBothPaths   = "-verify-attestation and -public-keys must be used together"
	cliVerifyConflict         = "attestation verification cannot be combined with agent, dump, or setup options"
	cliSetupDumpConflict      = "-setup and -dump are mutually exclusive"
	cliResetRequiresSetup     = "-really-delete-all-piv-keys requires -setup"
	cliResetConflict          = "-really-delete-all-piv-keys cannot be combined with -config; run it alone, then run -setup"
	cliResetComplete          = "✅ PIV applet reset. Run lugh -setup to provision a new key."
	cliConfigLoadFailed       = "Failed to load config:"
	cliVerifyNeedsAttestation = "attestation verification requires attestation: true in the config"
)

// Token and build diagnostics shared by commands.
const (
	msgNoYubiKey             = "no YubiKey detected"
	msgNoUsableSerial        = "YubiKey has no usable serial"
	msgEmptySlotCertificate  = "slot %s returned an empty certificate"
	msgHardwareBuildRequired = "on-token PQ requires the optional hardware-enabled build"
)

// Daemon and agent requests.
const (
	daemonSwapWarning               = "Warning: post-quantum secrets may be written to swap (%v). Run the agent with the systemd unit; see systemd.md."
	daemonSlotPurposeMismatch       = "slot %s is configured for %s but does not contain the expected classical key: %w"
	daemonNonPQWarning              = "Warning: socket %s (%s) serves a classical P-384 key (NOT post-quantum); use only for backwards compatibility with systems that do not yet support PQC SSH."
	daemonBackgroundWarning         = "Warning: lugh is meant to run as a background daemon."
	daemonMultipleInstancesWarning  = "Running multiple instances is likely to lead to conflicts."
	daemonServiceSuggestion         = "Consider using the launchd or systemd services."
	daemonPQUpgradeSuggestion       = "A post-quantum key can be added next to your existing key: run lugh -setup. It will be served on %s-pq."
	daemonConfigMismatch            = "Slot configuration mismatch:"
	daemonRemoveSocketFailed        = "failed to remove old agent socket: %w"
	daemonCreateSocketFolderFailed  = "failed to create UNIX socket folder: %w"
	daemonListenFailed              = "failed to listen on UNIX socket: %w"
	daemonSocketPermissionsFailed   = "failed to restrict UNIX socket permissions: %w"
	daemonListening                 = "Listening on %s (%s)"
	daemonTemporaryAcceptError      = "Temporary Accept error, sleeping 1s:"
	daemonAcceptFailed              = "Failed to accept connections:"
	daemonIdentifyFailed            = "cannot identify YubiKey: %w"
	daemonClientError               = "Agent client connection ended with error:"
	daemonStopping                  = "agent is stopping"
	daemonNoSocketIdentity          = "YubiKey enrollment has no identity for this socket"
	daemonEnrollmentMismatch        = "YubiKey enrollment does not match the daemon's listeners; restart with the intended token"
	daemonRenotifyFailed            = "Re-notify failed:"
	daemonReachFailed               = "could not reach YubiKey: %w"
	daemonSplitNeedsRecord          = "split identity requires a bound on-card PQ record"
	daemonMissingPQIdentity         = "slot %s does not contain the configured PQ identity"
	daemonMLDSANeedsPair            = "an ML-DSA SSH identity requires a configured ML-DSA-44/Ed25519 or ML-DSA-87/P-384 pair"
	daemonUnsupportedClassicalKey   = "unsupported classical public key %T (only %s is supported)"
	daemonProcessPublicKeyFailed    = "failed to process public key: %w"
	daemonMetadataMissingPublicKey  = "key metadata has no public key"
	daemonGetMetadataFailed         = "could not get key metadata: %w"
	daemonGetCertificateFailed      = "could not get certificate: %w"
	daemonCheckCertificateFailed    = "checking certificate in slot %s: %w"
	daemonRefuseHybridComponent     = "slot %s has a PIV hybrid certificate; refusing to expose its classical component"
	daemonKEMCannotSign             = "KEM identities do not support SSH signatures"
	daemonKeyTypeCannotSign         = "key type %s cannot sign"
	daemonPreparePrivateKeyFailed   = "failed to prepare private key: %w"
	daemonNoMatchingKey             = "no private keys match the requested public key"
	daemonNotifyFailed              = "Notify failed:"
	daemonKEMIdentityMismatch       = "KEM request does not match this identity"
	daemonCompositeFlagsUnsupported = "composite SSH signatures do not accept operation or RSA flags"
	daemonECDHPurposeMismatch       = "ECDH requested on slot %s which is configured for %s, not encryption"
	daemonSignPurposeMismatch       = "signature requested on slot %s which is configured for encryption only"
	daemonECDHRequested             = "ECDH requested using key: %s / %s"
	daemonNoStandaloneECDH          = "signer does not support standalone ECDH"
	daemonSignatureRequested        = "Signature requested using key: %s / %s"
	daemonUnsupportedSignFlags      = "unsupported or combined signature flags %#x"
	daemonSignFlagsKeyMismatch      = "operation flags %#x require a %s key, not %s"
	daemonPIVKeyNoECDH              = "PIV key in slot %s does not support ECDH"
	daemonOperationUnsupported      = "operation unsupported"
	daemonReadPQSerialFailed        = "read YubiKey serial for PQ enrollment: %w"
	daemonInvalidPQUnlock           = "invalid on-card PQ unlock request"
)

// Configuration.
const (
	msgConfigEmojiTooLong                  = "emoji must be at most 32 bytes"
	msgConfigEmojiControl                  = "emoji must not contain ASCII control characters"
	msgConfigInvalidPINPolicy              = "invalid pin-policy: %w"
	msgConfigInvalidTouchPolicy            = "invalid touch-policy: %w"
	msgConfigSkipTouchConflict             = "skip-touch conflicts with touch-policy other than never"
	msgConfigInvalidPIVSlot                = "invalid piv-slot %q (use 9a/9c/9d/9e or a retired slot 82–95)"
	msgConfigInvalidPQSlot                 = "invalid pq-slot %q (use 9a/9c/9d/9e or a retired slot 82–95)"
	msgConfigSamePairSlots                 = "piv-slot and pq-slot must refer to different slots"
	msgConfigClassicalSlotRequired         = "%s requires a piv-slot and no PQ key"
	msgConfigHybridSlotRequired            = "%s requires a classical piv-slot"
	msgConfigUnknownAlgorithm              = "unknown identity algorithm %q"
	msgConfigReadFile                      = "failed to read config file: %w"
	msgConfigParseFile                     = "failed to parse config file: use a YAML mapping with an identities list: %w"
	msgConfigSingleDocument                = "expected a single YAML configuration document"
	msgConfigUnknownRequirement            = "unknown identity requirement %q"
	msgConfigIdentityError                 = "identity %d: %w"
	msgConfigNoMatchingIdentities          = "no configured identities match the connected YubiKey"
	msgConfigIdentitiesError               = "identities: %w"
	msgConfigDevelopmentFirmwareBuild      = "YubiKey reported the development firmware placeholder 0.0.1; see the README for hardware build instructions"
	msgConfigDevelopmentFirmwareUnresolved = "YubiKey reported unresolved development firmware version 0.0.1"
	msgConfigDeviceModelRequired           = "conditional identities require device model information"
	msgConfigCheckDeviceModel              = "checking device model for conditional identities: %w"
	msgConfigDeviceCertificateRequired     = "conditional identities require the device attestation certificate"
	msgConfigRetiredSlotName               = "Retired(%s)"
	msgConfigNamedRetiredSlot              = "Retired(%s) / %s"
	msgAutoPQInvalidPinnedLayout           = "invalid pinned layout: %w"
	msgAutoPQInterruptedReservedSlot       = "interrupted native pair reserves slot %s for its PQ component"
	msgAutoPQInterruptedAlgorithm          = "interrupted native pair for %s requires its original purpose and algorithm"
	msgAutoPQInterruptedPlacement          = "interrupted setup for %s: specify PQ placement explicitly to resume"
	msgAutoPQIncompatibleClassicalSlot     = "%s: classical slot %s has an incompatible enrolled key; choose another piv-slot or specify pq-slot to replace it"
	msgAutoPQCheckClassicalSlot            = "checking classical slot %s for automatic placement: %w"
	msgAutoPQUnpinnedClassicalSlot         = "%s: classical slot %s already holds an unpinned key; choose another piv-slot or specify pq-slot to replace it"
	msgAutoPQNoFreeSlot                    = "no free PQ slot for %s; free a slot or specify pq-slot to replace it"
	msgAutoPQLayoutConflict                = "automatic PQ placement conflicts with the configured identities: %w"
	msgAutoPQAlgorithmMismatch             = "saved on-token PQ identity %s does not match requested algorithm %s"
	msgAutoPQSavedSlotConflict             = "slot %02x is already the PQ half of the saved identity in slot %02x; choose an unused piv-slot for the other identity"
	msgAutoPQCheckSlot                     = "checking PQ slot %s for automatic placement: %w"
	msgAutoPQCheckSavedIdentity            = "checking saved on-token PQ identity %s: %w"
	msgAutoPQChangedIdentity               = "saved on-token PQ identity %s has changed"

	msgConfigNonPQOptInRequired   = "%s is not post-quantum; use it only for backwards compatibility with systems that do not yet support PQC SSH, and set allow-non-pq: true to opt in"
	msgConfigNonPQOptInUnexpected = "allow-non-pq is only valid with ecdsa-sha2-nistp384, not %q"
)

// Public keys, attestation, and PIV storage.
const (
	msgAttestSlot                        = "attesting slot %s: %w"
	msgAttestReadDeviceCertificate       = "reading device attestation certificate: %w"
	msgAttestIncomplete                  = "incomplete attestation for %s"
	msgAttestBothHardwareComponents      = "; both hardware components"
	msgAttestClassicalComponentOnly      = "; classical component only"
	msgAttestReport                      = "\nAttestation (%s): %s\n"
	msgAttestMetadataRequired            = "managed PIV keys require slot metadata or attestation"
	msgAttestDeviceCertificateMissing    = "device attestation certificate (slot f9) is missing"
	msgAttestBadSignature                = "slot certificate was not signed by the card attestation key"
	msgAttestTokenSlotMismatch           = "slot attestation does not match this token and slot"
	msgKeyIncompletePair                 = "Slot %s provisioned; pair %s/%s is incomplete: %v\n"
	msgKeyPublicIdentityUnavailable      = "slot %s was provisioned but its public identity is unavailable: %w"
	msgKeyPIVIdentity                    = "\n🔑 PIV identity for slot %s:\n%s"
	msgKeyLabel                          = "Key"
	msgKeyEncryptionLabel                = "Encryption public key [not usable for SSH login]"
	msgKeyMLDSALabel                     = "Key [ML-DSA PIV public key, SPKI PEM]"
	msgKeyNoKey                          = "Key (%s): NO KEY (certificate object present)\n"
	msgKeyUnused                         = "Key (%s): UNUSED\n"
	msgKeyError                          = "Key (%s): ERROR: %v\n"
	msgAttestVerifyInvalidPublicKey      = "invalid OpenSSH public key: %w"
	msgAttestVerifyNoPublicKeys          = "%s: no public keys found"
	msgAttestVerifyUnsupportedPublicKey  = "unsupported OpenSSH key in attestation: %w"
	msgAttestVerifyNoUnmatchedKey        = "no unmatched public key in %s matches this attestation"
	msgAttestVerifyMatch                 = "Attestation line %d matches public key line %d (%s)\n"
	msgAttestVerifyNoAttestations        = "%s: no attestations found"
	msgAttestVerifyNoMatch               = "%s:%d: no matching attestation"
	msgAttestVerifyConsistency           = "Consistency checks passed. The supplied intermediates were not verified against a trusted root."
	msgAttestVerifyFileLine              = "%s:%d: %w"
	msgAttestVerifyReadFile              = "read %s: %w"
	msgAttestVerifyExpectedPair          = "expected base64(leaf)|base64(intermediate)"
	msgAttestVerifyInvalidLeaf           = "invalid leaf certificate: %w"
	msgAttestVerifyInvalidIntermediate   = "invalid intermediate certificate: %w"
	msgAttestVerifyIdenticalCertificates = "leaf and intermediate certificates are identical"
	msgAttestVerifyLeafVerification      = "leaf does not verify against the supplied intermediate: %w"
	msgAttestVerifyUnknown               = "unknown"
	msgAttestVerifyUnknownModel          = "unknown model"
	msgAttestVerifyDescription           = "slot %s, serial %s, %s"
	msgPIVStoragePINPrompt               = "PIV PIN: "
	msgPIVStorageReadPIN                 = "reading PIV PIN: %w"
	msgPIVStorageFirmwareRequired        = "PIV storage reporting requires known firmware below 6; card reports %d.%d.%d"
	msgPIVStorageObjectSupportRequired   = "PIV storage reporting requires PIV object support; see the README for build instructions"
	msgPIVStorageUnlock                  = "unlocking PIV storage: %w"
	msgPIVStorageReadObject              = "reading storage object %#06x: %w"
	msgPIVStorageReadSlot                = "reading storage slot %s: %w"
	msgPIVStorageReadSerial              = "reading YubiKey serial: %w"
	msgPIVStorageUnrecognizedManifest    = "Enrollment manifest not recognized; its objects are counted as shared storage."
	msgPIVStoragePendingEnrollment       = "Enrollment is pending; labels and public bytes describe the saved layout."
	msgPIVStorageUnattributedPublicData  = "Active public data could not be attributed to individual keys; measured bytes are counted as shared."
	msgPIVStorageHeading                 = "PIV storage (firmware %d.%d.%d; bytes of stored object contents)\n"
	msgPIVStorageTableHeader             = "SLOT\tIDENTITY\tCERTIFICATE\tSLOT DATA\tPUBLIC SHARD DATA\tTOTAL"
	msgPIVStorageUnverifiedKey           = " (key not verified)"
	msgPIVStorageRetiredSlot             = "Retired"
	msgPIVStorageUsageTotals             = "\nPer-key data: %d bytes\nShared enrollment objects: %d bytes\nOther scanned PIV objects: %d bytes\n"
	msgPIVStorageProtectedObjects        = "Protected PIV objects read: %d bytes\n"
	msgPIVStorageMeasured                = "Measured PIV data: %d bytes (lower bound)\n"
	msgPIVStorageCapacity                = "Nominal PIV data capacity: %d bytes\n"
	msgPIVStorageUnreadable              = "Unreadable objects not counted:"
	msgPIVStorageMissingMetadata         = "Firmware lacks slot metadata; keys without readable data may not be listed."
	msgPIVStorageSeparateKeyBudget       = "Hardware private keys use none of the shared PIV data byte budget. The number of key slots is a separate limit."
	msgPIVStorageUnknownFreeSpace        = "Unscanned objects and card overhead are excluded; exact free space is unknown."
)

// Setup and reset.
const (
	setupMsgUnknownVersion = "(unknown version)"

	setupMsgInvalidSignatureAlgorithm   = "invalid signature algorithm configuration"
	setupMsgPQFirmwareRequired          = "key generation requires YubiKey firmware 4.3 or later"
	setupMsgHardwarePQUnavailable       = "hardware PQ provider is not available in this build"
	setupMsgEd25519EncryptionConflict   = "Ed25519 is incompatible with an encryption slot"
	setupMsgX25519SignatureConflict     = "X25519 is incompatible with a signature slot"
	setupMsgMLDSARoleConflict           = "ML-DSA conflicts with the configured role or purpose"
	setupMsgMLKEMRoleConflict           = "ML-KEM conflicts with the configured role or purpose"
	setupMsgUnsupportedAlgorithm        = "unsupported setup algorithm %d"
	setupMsgModernCurveFirmwareRequired = "Ed25519 and X25519 require firmware >= 5.7.0"
	setupMsgUnresolvedFirmware          = "unresolved development firmware version 0.0.1"
	setupMsgInvalidPIVSlot              = "invalid PIV slot for %s"
	setupMsgReciprocalPairRequired      = "slot %s requires its reciprocal pair in the same setup"
	setupMsgDuplicateSlot               = "slot %s is configured more than once for setup"
	setupMsgSlotError                   = "slot %s: %w"
	setupMsgInvalidPINPolicy            = "invalid PIN policy %q: must be \"once\", \"always\", or \"never\""
	setupMsgInvalidTouchPolicy          = "invalid touch policy %q: must be \"always\", \"never\", or \"cached\""

	setupMsgPINPrompt                   = "PIN: "
	setupMsgReadPINFailed               = "Failed to read PIN:"
	setupMsgRetrieveManagementKeyFailed = "Failed to retrieve management key (wrong PIN?):"
	setupMsgNoStoredManagementKey       = "No PIN-protected management key is stored on the device."
	setupMsgConnectFailed               = "Failed to connect to the YubiKey:"
	setupMsgResetWarningTitle           = "DANGER: RESET PIV APPLET"
	setupMsgResetWarningKeys            = "This will permanently delete all PIV keys on this YubiKey."
	setupMsgResetWarningAccess          = "SSH access may break and existing ciphertext may become"
	setupMsgResetWarningUndecryptable   = "undecryptable."
	setupMsgResetWarningFailed          = "Failed to display reset warning:"
	setupMsgResetPrompt                 = `To reset the PIV applet, type "delete": `
	setupMsgReadResponseFailed          = "Failed to read response:"
	setupMsgAborting                    = "Aborting..."
	setupMsgResetting                   = "Resetting YubiKey PIV applet..."
	setupMsgResetFailed                 = "Failed to reset YubiKey:"
	setupMsgMetadataNoPublicKey         = "key metadata has no public key"
	setupMsgGetKeyMetadata              = "get key metadata: %w"
	setupMsgCannotConfirmEmptySlot      = "cannot confirm an empty slot without metadata: %w"
	setupMsgGetCertificate              = "get certificate: %w"

	setupMsgHardwarePQWarningPrefix = "\n🧪 "
	setupMsgHardwarePQOperations    = "🔐 Both PQ and classical private operations run on the YubiKey."
	setupMsgSoftwarePQWarning       = "\n⚠️  Post-quantum signatures are performed off-yubikey for these identities:"
	setupMsgSoftwarePQSlot          = "    • %s\n"
	setupMsgSoftwarePQExplanation   = `
    This helps protect against attacks from future quantum computers
    or against advances in traditional cryptanalysis.
    For identities requiring a PIN, your YubiKey keeps the post-quantum
    part of your key encrypted; after you unlock it with your PIV PIN,
    your computer reads that part to sign or decrypt. Identities with
    pin-policy: never store it unencrypted without requiring a PIN.`
	setupMsgSoftwarePQFirmware = "    YubiKeys with firmware 6 or later can do this themselves,\n    but this one is running an earlier firmware.\n"
	setupMsgSoftwarePQTrust    = `
    Your computer could copy that part of your key. Only use this
    YubiKey and enter your PIN on a computer you trust.`
	setupMsgSoftwarePQClassical = `
    For hybrid keys, your YubiKey still handles the classical part of
    signing or encryption.
	`
	setupMsgComplete                  = "✅ Done! This YubiKey is ready to go."
	setupMsgTouchRequired             = "🤏 When the YubiKey blinks, touch it to authorize the operation."
	setupMsgTouchCachedHint           = "🤏 When the YubiKey blinks, touch it to authorize the operation (cached for 15s)."
	setupMsgNextSteps                 = "Next steps: ensure lugh is running via launchd, systemd, or another service."
	setupMsgBaseSSHNextSteps          = `Set SSH_AUTH_SOCK to the base socket and test with "ssh-add -L".`
	setupMsgNamedSSHNextSteps         = "For named SSH identities, run with -l PATH and set IdentityAgent"
	setupMsgNamedSSHConfig            = "to PATH-<name> in your SSH config."
	setupMsgBackupReminder            = "💭 Remember: everything breaks, have a backup plan."
	setupMsgSlotNotEd25519            = "slot %s is not Ed25519"
	setupMsgSlotNotP384               = "slot %s is not P-384"
	setupMsgUnsupportedSplitSignature = "unsupported split signature algorithm"
	setupMsgWrongKEMCurve             = "slot %s uses the wrong KEM curve"
	setupMsgSplitPublicKey            = "\n🔑 Slot %s split public key:\n"
	setupMsgPQMetadataSaved           = "🔐 PQ seeds and public enrollment metadata saved on the YubiKey."

	setupMsgNonPQWarning                 = "\n⚠️  WARNING: The following identities use classical P-384 ONLY (NOT post-quantum):"
	setupMsgNonPQSlot                    = "    • %s\n"
	setupMsgNonPQExplanation             = "\n    Classical P-384 keys provide NO protection against quantum computers.\n    Use them ONLY for backwards compatibility with systems that do not yet\n    support post-quantum SSH. Prefer ssh-mldsa44-ed25519 or ssh-mldsa87-p384\n    whenever possible.\n"
	setupMsgClassicalP384Detail          = " (P-384, NOT post-quantum)"
	setupMsgCannotReplaceNativeHalf      = "slot %s is part of an existing native PQ pair; choose a free slot or reset the PIV applet instead"
	setupMsgClassicalCertificateRequired = "classical P-384 enrollment needs a writable PIV certificate slot"
	setupMsgOmittedClassicalP384Prompt   = "Slot(s) %s hold P-384 key(s) with unsigned certificates matching Lugh's format that are not in this configuration.\nIf these are Lugh identities whose enrollment metadata was lost, answer No and rerun with your complete -config.\nContinue without enrolling these slot(s) (existing keys and certificates will NOT be modified)? [y/N]: "
	setupMsgOmittedClassicalP384Declined = "setup canceled; rerun with your complete -config to include the existing P-384 slot(s)"

	setupMsgCredentialLengthBytes      = "6–8 bytes"
	setupMsgCredentialLengthFIPS       = "exactly 8 characters (8 bytes)"
	setupMsgCredentialLengthCharacters = "6–8 characters (up to 8 bytes in UTF-8)"
	setupMsgCredentialTooManyBytes     = "the input uses %d bytes; PIV allows at most %d"
	setupMsgCredentialUnitBytes        = "bytes"
	setupMsgCredentialUnitCharacters   = "characters"
	setupMsgCredentialInvalidUTF8      = "the input is not valid UTF-8"
	setupMsgCredentialTooShort         = "the input has %d %s; at least %d are required"
	setupMsgCredentialCardRejection    = "%w. The new value passed the length check; the card may have rejected a character or a value that fails its complexity policy. Try a different value"
	setupMsgNewCredentialPrompt        = "🔢 New YubiKey PIN/PUK: "
	setupMsgCredentialRejected         = "PIN/PUK rejected: %v. Expected %s. Try again.\n"
	setupMsgChooseCredential           = "\n🔢 Choose a YubiKey PIV PIN/PUK of %s.\n"
	setupMsgSharedCredential           = "    Setup uses the same value for both."
	setupMsgCredentialLockout          = "❌  If both are blocked by too many incorrect attempts, a PIV reset"
	setupMsgCredentialLockoutErases    = "    is required and erases the keys."
	setupMsgRepeatCredential           = "🔢 Repeat YubiKey PIN/PUK: "
	setupMsgPINMismatch                = "PINs don't match!"
	setupMsgReticulating               = "🧪 Reticulating splines..."
	setupMsgCurrentPINPrompt           = "🔢 Current YubiKey PIN (Enter for default 123456): "
	setupMsgChangePINFailed            = "Could not change the YubiKey PIV PIN: %v. Check `ykman piv info` before retrying."
	setupMsgChangePUKFailed            = "Could not change the YubiKey PIV PUK: %v. The PIN has already changed. Check `ykman piv info` before retrying."
	setupMsgChangeManagementKeyFailed  = "Could not change the PIV management key: %v. The PIN and PUK have already changed."
	setupMsgSaveManagementKeyFailed    = "Failed to save management key metadata:"
	setupMsgVerifyNewPINFailed         = "Could not verify the new PIV PIN before sealing PQ seeds: %v"
	setupMsgGenerateKeyFailed          = "Could not generate the requested key in PIV slot %s: %v. Setup stopped without switching algorithms."

	setupMsgReadSerial               = "reading YubiKey serial: %w"
	setupMsgUntrackedPQSeeds         = "the YubiKey has PQ seeds without enrollment metadata; rerun -setup with the original complete configuration. Recovery will not generate or replace keys"
	setupMsgUntrackedPQSeedsSlot     = "slot %02x: %s"
	setupMsgRecoveryRefusedSlot      = "slot %s (%s): %s"
	setupMsgRecoveryRefusedLayout    = "%s: %s"
	setupMsgRecoveringManifest       = "Recovering missing public enrollment metadata; existing keys and credentials will not be changed."
	setupMsgKEMConfigurationRequired = "generating KEM for %s requires the original or an explicit YAML configuration"
	setupMsgAlreadyComplete          = "✅ Setup is already complete; no keys or enrollment metadata changed."
	setupMsgExistingDevice           = "Existing device configuration detected."
	setupMsgSkippedClassical         = "⚠️  %s: Standalone P-256 key generation is no longer supported.\n"
	setupMsgExistingEnrollment       = "Existing enrollment found; keeping matching identities."
	setupMsgPairedBaseIdentity       = "🔗 %s (paired identity on the base socket)\n"
	setupMsgPairedNamedIdentity      = "🔗 %s (paired %s identity)\n"
	setupMsgPairEd25519Detail        = " (Ed25519, classical)"
	setupMsgPairX25519Detail         = " (X25519, classical)"
	setupMsgPairP256Detail           = " (P-256, classical)"
	setupMsgPairP384Detail           = " (P-384, classical)"
	setupMsgPairMLDSA44Detail        = " (ML-DSA-44, post-quantum)"
	setupMsgPairMLDSA87Detail        = " (ML-DSA-87, post-quantum)"
	setupMsgPairMLKEM768Detail       = " (ML-KEM-768, post-quantum)"
	setupMsgReplaceIdentity          = "%s⚠️  Replace %s%s: %s\n"
	setupMsgAddIdentity              = "%s➕ Add %s%s\n"
	setupMsgKeepIdentity             = "%s🔑 Keep %s%s\n"
	setupMsgEncodeRetainedKey        = "encoding retained public key for %s: %w"
	setupMsgSSHPublicKey             = "SSH public key"
	setupMsgEncryptionPublicKey      = "encryption public key [not usable for SSH login]"
	setupMsgKeptPublicKey            = "\n🔑 Slot %s %s (kept):\n%s"

	setupMsgPQObjectSupportRequired           = "on-card software PQ requires PIV object support; see the README for build instructions"
	setupMsgFIPSNeverPIN                      = "%s: this FIPS YubiKey does not support pin-policy: never; use once or always"
	setupMsgCheckSlotReplacement              = "checking replacement of slot %02x: %w"
	setupMsgNoCurrentHybridEntry              = "slot %02x has no current PIV hybrid entry"
	setupMsgNoMatchingHybridEntry             = "slot %02x has no matching PIV hybrid entry for its PIN policy"
	setupMsgExistingPIVObject                 = "slot %02x has existing PIV data object; refusing to overwrite without slot metadata"
	setupMsgReadPQData                        = "reading PQ data for slot %02x: %w"
	setupMsgRefuseNewSeedOnExistingKey        = "refusing to bind a new PQ seed to an existing PIV key"
	setupMsgRefuseNewPQOnExistingClassical    = "refusing to pair a new PQ key with an existing classical key"
	setupMsgRefuseIncompletePQPair            = "refusing an incomplete PQ pair"
	setupMsgEnrollmentObjectSupportRequired   = "on-card enrollment requires PIV object support; see the README for build instructions"
	setupMsgPendingNotChecked                 = "pending enrollment has not been checked for unselected PQ seeds"
	setupMsgNoPublishableEnrollment           = "replacement would leave no publishable enrollment"
	setupMsgWritableCertificateRequired       = "split enrollment needs a writable PIV certificate slot"
	setupMsgCertificateChanged                = "certificate in slot %s changed after planning; rerun setup"
	setupMsgCertificateRemovalSupportRequired = "certificate removal requires PIV object support; see the README for build instructions"
	setupMsgAuthenticateHybrid                = "authenticating PIV hybrid in slot %s: %w"
	setupMsgReserveEnrollment                 = "reserving pending enrollment: %w"
	setupMsgRemoveCertificate                 = "removing old certificate in slot %s: %w"
	setupMsgVerifyCertificateRemoval          = "cannot verify certificate removal in slot %s"
	setupMsgPublishEnrollment                 = "publishing public enrollment: %w"

	setupMsgDuplicateIdentity                 = "identity for slot %s is configured more than once"
	setupMsgDuplicateSocket                   = "socket %q is configured more than once"
	setupMsgComplementaryPairRequired         = "slot %s requires a reciprocal, complementary pair"
	setupMsgReadSlotMetadata                  = "reading metadata for slot %s: %w"
	setupMsgAttestSlot                        = "attesting slot %s: %w"
	setupMsgAttestationUnavailable            = "slot attestation unavailable"
	setupMsgMetadataAndAttestationUnavailable = "slot metadata and attestation unavailable"
	setupMsgSlotMetadataNoPublicKey           = "slot %s metadata has no public key"
	setupMsgReadSlotCertificate               = "reading certificate for slot %s: %w"
	setupMsgCannotDetermineEmptySlot          = "cannot determine whether slot %s is empty: %w"
	setupMsgUnsupportedPQRecord               = "unsupported PQ record"
	setupMsgInvalidPinnedPair                 = "invalid pinned hardware pair"
	setupMsgSelectedSlotTwice                 = "slot %s is selected more than once"
	setupMsgInvalidPendingPins                = "invalid pending public enrollment pins"
	setupMsgWrongPinsSerial                   = "public enrollment pins have the wrong serial"
	setupMsgInvalidPinnedLayout               = "invalid pinned layout: %w"
	setupMsgInterruptedNativePair             = "interrupted native pair %02x/%02x requires both original slots and the same purpose and algorithm"
	setupMsgCannotMovePinnedPair              = "cannot move the pinned pair in slot %s; restore its original pq-slot"
	setupMsgNoMatchingEnrollment              = "PQ layout has no matching public enrollment metadata"
	setupMsgDifferentPQLayout                 = "PQ layout differs from public enrollment metadata"
	setupMsgDuplicatePQRecord                 = "duplicate PQ record in public enrollment pins"
	setupMsgDifferentPinnedSplit              = "pinned split identity in slot %s differs from the card's PQ layout"
	setupMsgUnselectedKeyChanged              = "unselected pinned public key in slot %s changed or is unavailable"
	setupMsgPinnedPair                        = "pinned pair in slot %s: %w"
	setupMsgInvalidPinnedPublicKey            = "invalid pinned public key in slot %s"
	setupMsgInvalidPQRecordSlot               = "invalid PQ record slot %02x"
	setupMsgPQRecordBinding                   = "PQ record binding: %w"
	setupMsgCheckLegacyIdentity               = "checking legacy Authentication identity: %w"
	setupMsgOlderOrUnpinnedPQKey              = "slot %s contains an older or unpinned PQ key; use a free slot for a new enrollment"
	setupMsgCheckCertificate                  = "checking certificate in slot %s: %w"
	setupMsgUnownedHybridCertificate          = "slot %s has an unowned PIV hybrid certificate; refusing to replace it"
	setupMsgReadHybrid                        = "reading PIV hybrid in slot %s: %w"
	setupMsgHybridBindingMismatch             = "PIV hybrid certificate in slot %s does not match the current card key"
	setupMsgIncompatibleEncryptedIdentity     = "existing software PQ identity is incompatible"
	setupMsgReplaceExternalHybridReason       = "the existing PIV hybrid does not match the requested key or policy; its key and seed will be replaced"
	setupMsgChangedBindingReason              = "the card no longer matches the saved public key or its policy"
	setupMsgMigrateSplitReason                = "the software PQ identity must be replaced with an on-card pair"
	setupMsgChangedRoleReason                 = "the slot changes between signing and key agreement"
	setupMsgUnknownPolicyReason               = "the slot is occupied but its PIN/touch policy cannot be verified"
	setupMsgAlgorithmMismatchReason           = "the key algorithm does not match the requested setup"
	setupMsgCannotReuseKeyReason              = "setup will not reuse an existing key in a new identity"
	setupMsgPolicyMismatchReason              = "the PIN or touch policy does not match the requested setup"
	setupMsgPairedReplacementReason           = "the paired slot is being replaced; both halves will be regenerated"
	setupMsgC2SPHybridData                    = "slot %s has C2SP hybrid data; refusing to replace the key"
	setupMsgC2SPForeignEntries                = "slot %s has bound C2SP data from another application; refusing to replace the key"

	setupMsgParsePQData                    = "parsing PQ data for slot %02x: %w"
	setupMsgInterruptedPQReplacement       = "interrupted replacement of pinned PQ record %02x cannot be resumed safely"
	setupMsgInterruptedIdentityReplacement = "interrupted replacement of pinned identity %s cannot be resumed safely"
	setupMsgInterruptedExternalHybrid      = "interrupted external hybrid replacement in slot %02x; select the slot with its hybrid configuration to retry"
	setupMsgInterruptedPendingCert         = "interrupted replacement in slot %02x; rerun setup with the original configuration naming slot %02x"
	setupMsgInterruptedPendingClassical    = "interrupted standalone P-384 setup in slot %02x; rerun setup with the original configuration naming slot %02x"
	setupMsgUnownedC2SPHybridData          = "slot %02x has unowned C2SP hybrid data; refusing to replace the key"
	setupMsgUnselectedPendingSeed          = "pending enrollment has an unselected PQ seed in slot %02x; retry with the original YAML configuration"
	setupMsgInterruptedHybrid              = "slot %02x has an interrupted hybrid; retry with its hybrid configuration"
	setupMsgInterruptedHybridReason        = "the interrupted hybrid will be replaced"
	setupMsgPendingSeedNotCurrent          = "pending PQ seed in slot %02x is no longer current"
	setupMsgPendingSeedNotOwned            = "pending PQ seed in slot %02x is not an owned hybrid"
	setupMsgPendingHybridPolicyMismatch    = "pending PIV hybrid in slot %02x does not match its PIN policy"
	setupMsgPendingCertificateNotEmpty     = "pending PIV hybrid in slot %02x no longer has an empty certificate slot"
	setupMsgAuthenticatePendingHybrid      = "authenticating pending hybrid in slot %02x: %w"
	setupMsgDerivePendingHybrid            = "deriving pending PIV hybrid in slot %02x: %w"
	setupMsgPendingHybridSuiteMismatch     = "pending PIV hybrid in slot %02x contains %s, not the requested %s; setup cannot prove this is the identity approved for replacement"
	setupMsgInvalidRecoveredPQLayout       = "invalid recovered PQ layout: %w"

	setupMsgPendingRekeyWarning         = "\nSlot %02x still holds the original %s identity after interrupted setup. Replacing it with %s will destroy that key.\n"
	setupMsgReadAfterCertificateRemoval = "reading slot %s after certificate removal: %w"
	setupMsgGenerateReplacementKey      = "generating replacement PIV key in slot %s: %w"
	setupMsgUnsupportedStoredPQSuite    = "unsupported stored PQ suite"

	setupMsgInventoryIncomplete                = "%s writable PIV object inventory incomplete: %w"
	setupMsgInvalidInventoryScope              = "invalid inventory scope"
	setupMsgStagingFirmwareOnly                = "object staging is only for affected YubiKey firmware (before 5.4.3)"
	setupMsgUnresolvedRecoveryExists           = "an unresolved setup recovery file already exists; rerun -setup"
	setupMsgForeignAllocationOrderBeforeStage  = "foreign allocation-order object; refusing setup before staging or key generation"
	setupMsgFullInventoryDeclined              = "full PIV inventory declined; card objects unchanged"
	setupMsgObjectExceedsWriteLimitStaging     = "object %06x has %d content bytes, exceeding the current WriteObject restoration API limit of %d; refusing staging"
	setupMsgExistingSealedNeedsIrisKey         = "existing sealed entries require the original Iris key; refusing staging"
	setupMsgIrisTooLargeForInit                = "Iris container is too large for safe initial sealing-key creation during staging"
	setupMsgIrisBackupDeclined                 = "Iris backup declined; no objects exported or staged"
	setupMsgOversizedDeviceAttestation         = "oversized device attestation certificate cannot be staged while verifying hardware key transitions"
	setupMsgCannotVerifyHardwareKey            = "cannot independently verify existing hardware key %02x on this firmware (imported keys have no slot attestation); refusing staging"
	setupMsgStagingDefaultCredentialsPopulated = "refusing to initialize default PIV credentials on affected firmware before staging because existing protected metadata or oversized PIV objects are present"

	setupMsgRecoveryFilePermissions  = "recovery file %s must be a regular file with mode 0600"
	setupMsgInvalidRecoveryFile      = "invalid setup recovery file: %w"
	setupMsgTrailingRecoveryData     = "trailing recovery file data"
	setupMsgRecoveryChecksumMismatch = "recovery file checksum mismatch"
	setupMsgRecoveryCardMismatch     = "recovery file does not describe this card or a supported operation"
	setupMsgInvalidIrisRetryCount    = "invalid Iris initialization retry count"
	setupMsgInvalidRecoveryPhase     = "invalid recovery phase"
	setupMsgInvalidSavedObject       = "invalid saved object"
	setupMsgUnauthorizedIrisExport   = "unauthorized Iris export in recovery file"
	setupMsgSavedObjectExceedsLimit  = "saved object %06x exceeds the current WriteObject restoration API limit of %d content bytes"
	setupMsgAbsentSavedObjectHasData = "absent saved object has data"
	setupMsgInvalidSavedControlID    = "invalid saved control object ID"
	setupMsgInvalidOutstandingIntent = "invalid outstanding object intent"
	setupMsgInvalidRecoveryOrder     = "invalid recovery object order"
	setupMsgRecoveryInstruction      = "💀 If setup crashes or is interrupted, replug the YubiKey if needed and simply run `lugh -setup` again with this same YubiKey on this computer to resume and restore saved objects (you may need to resume manually more than once). Do not reset PIV or delete the recovery file: %s."

	setupMsgApprovedKeyChanged               = "approved original key changed in setup plan"
	setupMsgCannotChangePendingKeygen        = "cannot change a pending key generation approval"
	setupMsgInvalidSavedKeySlot              = "invalid saved key slot"
	setupMsgSavedSeedPolicyMismatch          = "saved seed does not match approved suite/policy"
	setupMsgTruncatedRecoverySeed            = "truncated recovery seed"
	setupMsgOpenRecoverySeed                 = "opening recovery seed: %w"
	setupMsgAmbiguousSetupKey                = "uncheckpointed hardware key change is ambiguous"
	setupMsgMultipleAmbiguousKeys            = "corrupt setup recovery journal: multiple uncheckpointed hardware key changes; refusing approval"
	setupMsgAmbiguousSetupKeyDetail          = "%w in slot %02x: the generation reply/public checkpoint was lost, or another PIV writer replaced the key. Matching policies or attestation cannot distinguish these cases. Recovery file retained; explicit operator approval during -setup recovery is required to use this existing key"
	setupMsgVerifyRecoveryKey                = "verifying recovery key %02x: %w"
	setupMsgRecordedReplacementKeyChanged    = "recorded replacement key %02x changed"
	setupMsgRecoveryKeyPoliciesChanged       = "key %02x policies changed"
	setupMsgUncheckpointedKeyMismatch        = "uncheckpointed key %02x does not match the approved algorithm and policies"
	setupMsgUnexplainedKeyChange             = "unexplained hardware key change in slot %02x; recovery retained"
	setupMsgNoPreviousPublicKey              = "none (no previous public key recorded)"
	setupMsgGenerationGapFirmwareRequired    = "generation-gap approval requires the affected card's saved firmware"
	setupMsgUncheckpointedKeyOutsidePhase    = "uncheckpointed key outside the saved key-generation phase; refusing approval"
	setupMsgAmbiguousKeyApprovalUnavailable  = "%w: approval unavailable: %v"
	setupMsgAmbiguousKeyNotApproved          = "%w: existing-key use not approved"
	setupMsgHardwareKeysChangedDuringConfirm = "hardware keys changed during recovery confirmation"
	setupMsgKeyChangedDuringConfirm          = "key %02x changed during recovery confirmation"
	setupMsgKeyGenerationDiffersApproval     = "key generation differs from saved approval"
	setupMsgSeedMustBeDurable                = "seed must be durable before key generation"
	setupMsgKeyGenerationNoProgress          = "key generation made no progress; refusing repeated regeneration"

	setupMsgPINRequiredForRecovery             = "current PIN required for recovery inventory"
	setupMsgInvalidStagedCertificate           = "invalid staged certificate object"
	setupMsgFinalPhysicalObjectMismatch        = "final physical object %06x does not match checkpoint"
	setupMsgRecoveryRemoveFailed               = "setup completed and verified, but its complete recovery checkpoint could not be removed: %w"
	setupMsgInterruptedSetupDetected           = "Interrupted setup detected. Restoring saved objects and completing the saved enrollment before considering any new configuration."
	setupMsgRecoveryContainsIrisBackup         = "This recovery file contains the explicitly authorized oversized Iris backup, including its shared sealing key, until recovery completes."
	setupMsgSavedSetupCompleted                = "Saved setup completed and physically verified; recovery file removed. Rerun -setup to apply any new configuration."
	setupMsgDrainReconnecting                  = "YubiKey disconnected while relocating PIV object %06x; attempting to reconnect (if this fails, replug the YubiKey if needed and run `lugh -setup` again to resume manually)...\n"
	setupMsgReconnectCardMismatch              = "reconnected to a different YubiKey or firmware version during recovery"
	setupMsgDrainReconnectFailed               = "%w (reconnect failed: %v)"
	setupMsgDrainPostReconnectCheckFailed      = "%w (post-reconnect check failed: %v)"
	setupMsgInvalidProtectedManagementMetadata = "invalid saved protected management metadata"
	setupMsgInvalidProtectedMetadataField      = "invalid protected metadata field"
	setupMsgInvalidProtectedManagementKey      = "invalid protected management key"

	setupMsgReadObject                         = "reading object %06x: %w"
	setupMsgObjectReplacementExceedsWriteLimit = "object %06x replacement has %d content bytes, exceeding the current WriteObject API limit of %d"
	setupMsgCannotStageNonWritableObject       = "cannot stage a non-writable PIV object ID"
	setupMsgObjectUpdateOutsideApply           = "object update outside setup apply phase"
	setupMsgIrisInitMustBeSmall                = "Iris initialization must remain a small object during setup apply"
	setupMsgIrisChangedBeforeInit              = "Iris changed since its saved control; refusing initialization"
	setupMsgRefuseReplaceIrisKey               = "refusing to replace the existing Iris sealing key"
	setupMsgIrisInitNoProgress                 = "Iris initialization made no progress after one retry"
	setupMsgIrisInitFailedVerification         = "Iris initialization failed verification"
	setupMsgSavedSeedsMissingIrisKey           = "saved seeds depend on the missing initial Iris key"
	setupMsgRecoveryControlObjectChanged       = "recovery control object %06x changed"
	setupMsgUnexpectedRecoveryObjectContents   = "unexpected contents at recovery object %06x; no further writes"
	setupMsgNewPIVObjectDuringRecovery         = "new PIV object %06x appeared during interrupted setup; recovery retained"
	setupMsgUnexplainedPendingObject           = "unexplained pending object contents"
	setupMsgPendingObjectNoProgress            = "pending object write made no progress after one freshly validated retry"
	setupMsgUnexpectedIrisDuringInitRecovery   = "unexpected Iris contents during initialization recovery"
	setupMsgIrisInitIncompleteWithSeeds        = "Iris initialization is incomplete but saved seeds already depend on its key"
	setupMsgCannotMutateNonWritableObject      = "cannot mutate a non-writable PIV object ID"
	setupMsgObjectMutationNoOriginal           = "object mutation has no durable original"
	setupMsgObjectChangedBeforeMutation        = "object %06x changed before mutation"
	setupMsgAnotherObjectIntentOutstanding     = "another object intent is outstanding"
	setupMsgPhysicalObjectReadBackFailed       = "physical object %06x failed read-back"
	setupMsgInvalidAllocationOrder             = "invalid allocation-order metadata"
	setupMsgAllocationOrderTooLarge            = "allocation-order metadata exceeds safe small-object limit"
	setupMsgForeignAllocationOrderOverwrite    = "foreign allocation-order object; refusing overwrite"
	setupMsgNoFinalObjectsToRestore            = "setup has no final objects to restore"
	setupMsgInvalidRestoredPrefix              = "invalid restored prefix at %06x"
)

// Prompts, notifications, and WSL.
const (
	promptPINTitle              = "🔢 YubiKey PIN"
	promptPINEnter              = "🔢 Enter the PIN that unlocks your YubiKey:"
	promptPINOK                 = "OK"
	promptPINCancel             = "Cancel"
	promptDarwinPINSerial       = "YubiKey serial number: {{ .Serial }} "
	promptDarwinPINTries        = "({{ .Tries }} tries remaining)"
	promptDarwinPINExecuteError = "failed to execute osascript: %v"
	promptDarwinPINParseError   = "failed to parse osascript output: %v"
	promptPinentryDescription   = "🔢 Unlock YubiKey %d (%d tries remaining)."
	promptPinentryPrompt        = "YubiKey PIN:"
	promptWSLPINSerial          = "YubiKey serial number: %d (%d tries remaining)"

	promptNonPQTerminalError  = "confirming non-post-quantum key generation requires an interactive terminal: %w"
	promptNonPQWarningTitle   = "WARNING: NON-POST-QUANTUM KEY (P-384 ONLY)"
	promptNonPQWarningNoPQ    = "Classical P-384 provides NO post-quantum security."
	promptNonPQWarningCompat  = "Use ONLY for backwards compatibility with systems that do"
	promptNonPQWarningCompat2 = "not yet support post-quantum SSH."
	promptNonPQQuestion       = "Generating non-PQ P-384 key(s) in %s. Type “yes non pq” in ALL CAPS, without spaces, to continue: "
	promptNonPQNotConfirmed   = "non-post-quantum key generation not confirmed; no keys were changed"

	experimentalHardwarePQ         = "On-token PQ requires compatible firmware 6+ development YubiKeys, which are not generally available."
	promptReplacementTerminalError = "replacing keys requires an interactive terminal: %w"
	promptUnverifiedTerminalError  = "confirming unverified slots requires an interactive terminal: %w"
	promptUpstreamUpgradeDeclined  = "post-quantum key not added; no keys were changed"
	promptUpstreamUpgradeQuestion  = "\nYour existing key keeps its socket. Add the post-quantum key above on the same socket path with -pq appended? [y/N]: "
	promptDestructiveWarningBorder = "⚠️  ⚠️  ⚠️  ⚠️  ⚠️  ⚠️  ⚠️  ⚠️  " +
		"⚠️  ⚠️  ⚠️  ⚠️  ⚠️  ⚠️  ⚠️  ⚠️  " +
		"⚠️"
	promptDestructiveWarningLine       = "⚠️  %-58s  ⚠️\n"
	promptReplacementWarningTitle      = "DANGER: KEY REPLACEMENT"
	promptReplacementWarningListed     = "Only keys listed as “Replace” above may be wiped."
	promptReplacementWarningKept       = "All other existing keys will be kept."
	promptReplacementWarningAccess     = "Replacing keys can break SSH access or make existing"
	promptReplacementWarningCiphertext = "ciphertext undecryptable."
	promptReplacementQuestion          = "To approve the listed replacements, type “yes im sure i want to wipe keys” in ALL CAPS, without spaces: "
	promptReplacementNotConfirmed      = "key replacement not confirmed; no keys were changed"
	promptUnverifiedWarning            = "\n💥 You've got a YubiKey with firmware below 5.3 that has a management key set. We suspect you've previously used PIV for something!\n" +
		"If you've previously generated keys and imported them into your YubiKey, it's impossible for us to identify them automatically.\n" +
		"If you have done so, we may interpret the slot as 'empty' when it's currently in use. Keys generated on-YubiKey are identifiable automatically and will be flagged correctly.\n\n"
	promptUnverifiedWithConfigQuestion    = "You've given us a config, which will have us generating keys in slots %s. Are you certain these slots are safe? Type yes im sure in all caps with no spaces to confirm: "
	promptUnverifiedWithoutConfigQuestion = "We're running without a config. Slot %s looks like it's free - are you certain there is no imported key present in the slot? Type yes im sure in all caps with no spaces to confirm: "
	promptUnverifiedNotConfirmed          = "setup not confirmed; no keys were changed"
	promptSetupConfirmTerminalError       = "setup confirmation requires an interactive terminal"
	promptSetupInventoryQuestion          = "☢️ Due to firmware misbehavior on this version of Yubikey firmware, we're going to need to do some object shuffling before we can re-generate a key. We know about lugh (and legacy yubikey-agent) generated keys. In order to do this correctly, we need to know if you've used other applications so that we can scan for them and handle them appropriately, which will take ~60 seconds. Have you used other applications with this Yubikey's PIV mode? [y/N]: "
	promptSetupForeignInventoryQuestion   = "☢️ Due to firmware misbehavior on this version of Yubikey firmware, setup needs to shuffle PIV objects before making changes. Other applications' PIV data was found on this YubiKey, so a full scan of all PIV objects (~60 seconds) is required to preserve it safely. Run the full scan and continue? [y/N]: "
	promptSetupIrisBackupQuestion         = "🚸 The Iris object containing the shared encryption key that protects your PQ key material is abnormally large (%d bytes; normally 36), on YubiKey %d. Setup must temporarily back up that object, including the encryption key, to %s. This exposes the sealing key on disk, where access to it can compromise your sealed PQ material. The file is restricted to your user and removed after setup succeeds. If interrupted, it persists until you rerun setup and recovery finishes. Continue with this backup? [y/N]: "
	promptSetupAmbiguousKeyQuestion       = "YubiKey %d, slot %02x has an uncheckpointed changed key matching the approved algorithm and PIN/touch policies.\nPublic key fingerprints (SHA-256 of SPKI):\n  Previous: %s\n  Existing: %s\nThis could be this setup's generation with a lost reply/checkpoint, or a key generated by another application. Attestation cannot prove which operation generated it. Approving attributes this existing key to the saved setup; it will NOT be regenerated and the old private key cannot be restored.\nUse THIS EXISTING key to complete the saved setup? [y/N]: "

	promptPINLockoutInstructions = `The YubiKey PIV PIN is blocked (0 retries remaining).

If lugh is running, release its card lock first with:
  killall -HUP lugh
or:
  ssh-add -D
Then unblock the PIN using the PUK:
  ykman piv access unblock-pin
The command lugh -setup initially sets the PUK to the same value as the PIN.

If all PUK attempts are also exhausted, the keys on the YubiKey are
permanently irrecoverable. Reset the PIV applet (this erases all PIV keys):
  lugh -setup -really-delete-all-piv-keys
Then provision new keys:
  lugh -setup`

	notificationTouchMessage     = "Please touch your YubiKey for %s."
	notificationTouchTitle       = "Lugh touch requested"
	notificationAutoClearButton  = "This alert will automatically clear itself."
	notificationUnsupportedError = "touch notifications are unsupported on %s"
	notificationStartError       = "start touch notification: %w"
	notificationBusConnectError  = "connect to the desktop session bus: %w"
	notificationApplicationName  = "Lugh"
	notificationSendError        = "send desktop notification: %w"
	notificationDismissError     = "Failed to dismiss desktop notification:"

	wslListDevicesError    = "WSL: failed to list USB devices"
	wslAttachDeviceError   = "WSL: failed to attach USB device (busid: %s)"
	wslNoSharedDeviceError = "WSL: no YubiKey shared or attached, please run `usbipd bind --force --busid <busid>` on Windows as administrator"
	wslDetachDeviceError   = "WSL: failed to detach USB device (busid: %s)\n"
)

// Enrollment and agent runtime.
const (
	msgCardPQObjectReadRequired = "on-card PQ storage requires PIV object support; see the README for build instructions"
	msgClassicalSlotError       = "classical slot %s: %w"

	daemonSwapActive = "swap is active and this process may be swapped out"

	enrollmentNotSplit                     = "slot is not a split identity"
	enrollmentUnsupportedSplitAlgorithm    = "unsupported split signature algorithm"
	enrollmentSerialMismatch               = "PQ enrollment belongs to token %d, not %d"
	enrollmentSlotError                    = "slot %s: %w"
	enrollmentDuplicateSplitIdentity       = "split identity configured more than once"
	enrollmentRecordError                  = "PQ record %d: %w"
	enrollmentInvalidClassicalSlot         = "invalid classical slot %x"
	enrollmentInvalidClassicalPolicy       = "classical slot %s requires a valid PIN and touch policy"
	enrollmentClassicalSigningMismatch     = "classical slot %s does not match PQ signing record"
	enrollmentClassicalKEMMismatch         = "classical slot %s does not match PQ KEM record"
	enrollmentUnsupportedRecordType        = "unsupported PQ record type %q"
	enrollmentInvalidPins                  = "invalid public enrollment pins"
	enrollmentInvalidPinnedSlot            = "invalid slot in public enrollment pins"
	enrollmentInvalidPinnedRole            = "invalid PQ role in public enrollment pins"
	enrollmentInvalidPinnedKEMCurve        = "invalid KEM curve in public enrollment pins"
	enrollmentInvalidPinnedPair            = "invalid paired slot in public enrollment pins"
	enrollmentInvalidPinnedAlgorithm       = "invalid signature algorithm in public enrollment pins"
	enrollmentDuplicatePinnedSocket        = "duplicate socket in public enrollment pins"
	enrollmentProvisioningIncomplete       = "incomplete enrollment provisioning; finish or reset setup before using this token"
	enrollmentSplitMetadataMismatch        = "split identity %s differs from on-card public metadata"
	enrollmentSoftwarePQNeedsHardwareBuild = "software PQ identities %s cannot be used: this YubiKey supports native hardware post-quantum keys; see the README for hardware build instructions, then re-run -setup"
	enrollmentSoftwarePQNeedsNewLayout     = "software PQ identities %s cannot be used on firmware 6 or later; re-run lugh -setup with free slots or explicit pq-slot values"
	enrollmentInvalidPublicMetadata        = "invalid public metadata for on-card PQ: %w"
	enrollmentMissingSplitRecords          = "missing PQ records for split enrollment"
	enrollmentPinnedSlotError              = "pinned slot %s: %w"
	enrollmentPinnedKeyChanged             = "pinned public key in slot %s changed"
	enrollmentMissingPublicMetadata        = "on-card public enrollment metadata is missing"
	enrollmentCheckSigningSlotFailed       = "checking signing slot: %w"
	enrollmentCheckAuthenticationFailed    = "checking authentication slot: %w"
	enrollmentCheckPQDataFailed            = "checking on-card PQ data: %w"
	enrollmentSeedWithoutMetadata          = "on-card PQ seed has no enrollment metadata; refusing to infer a layout"
	enrollmentSeedWithoutMetadataRetry     = "%w; rerun -setup with the original complete configuration"
	enrollmentNativeSigningNeedsLayout     = "native ML-DSA requires a current on-card enrollment"
	enrollmentCheckLayoutFailed            = "checking existing token layout: %w"
	enrollmentPossibleSplitWithoutMetadata = "token has a possible split enrollment without on-card public metadata"
	enrollmentUnresolvedFirmware           = "unresolved development firmware version 0.0.1"
	enrollmentReadSerialFailed             = "reading token serial: %w"
	enrollmentNativePairNotProvisioned     = "native PQ pair %s (%s, classical slot %s) is not in the on-card enrollment; run lugh -setup with the same -config to review the diff"
	enrollmentConditionalNeedsToken        = "connect the intended YubiKey before starting with conditional identities"
	enrollmentCheckDefaultHybridSlotFailed = "checking Authentication before default hybrid setup: %w"
	enrollmentDefaultHybridSlotOccupied    = "Authentication (9a) is occupied; use an explicit YAML config to add ssh-mldsa87-p384 in a free slot without changing the existing key"
	enrollmentCheckFreshSlotFailed         = "checking slot %s before fresh setup: %w"
	enrollmentFreshSlotOccupied            = "slot %s is occupied; use explicit slot configuration instead of fresh inference"
	enrollmentNoFreePQSlot                 = "no free slot for a post-quantum key next to the existing Authentication key"

	enrollmentClassicalP384NotProvisioned = "classical P-384 identity %s is not in the on-card enrollment; run lugh -setup with the same -config to recover or provision it"
	enrollmentClassicalP384HybridConflict = "slot %s is enrolled as part of a post-quantum hybrid and cannot be used as a standalone P-384 identity"
	enrollmentLegacyHybridConflict        = "slot %s is enrolled as a hybrid identity and cannot be configured as a standalone legacy identity"
	enrollmentPendingNeedsConfig          = "incomplete enrollment provisioning in progress; rerun lugh -setup with your original -config (or, for a configless setup, pass a -config naming the interrupted slot)"
)

// Hardware provider and signers.
const (
	hardwarePQSlotError            = "PQ slot %s: %w"
	hardwarePairPolicyMismatch     = "paired keys require matching PIN policies (never, once, or always), a valid PQ touch policy, and classical touch-never"
	hardwareSlotNeedsMLDSA         = "PQ slot %s must contain an ML-DSA key"
	hardwareSigningSlotsError      = "signing slots %s and %s: %w"
	hardwareSigningSuiteMismatch   = "signing slots %s and %s must use %s"
	hardwareSlotNeedsMLKEM         = "PQ slot %s must contain ML-KEM-768"
	hardwareClassicalCurveMismatch = "classical slot %s must contain %s"
	hardwareUnsupportedSlotPolicy  = "PQ slot %s has an unsupported PIN or touch policy"
	hardwareNoDecapsulation        = "PIV key does not support ML-KEM decapsulation"

	signerUnsupportedAlgorithm = "unsupported algorithm %q for %s"
	signerInvalidSecretLength  = "invalid %s shared secret length %d"
	signerAllZeroSecret        = "invalid all-zero %s shared secret"
	signerECDHKeyTypeMismatch  = "ECDH requested for %s key but private key uses %s"
	signerPrivateKeyNoECDH     = "private key %T does not support ECDH"
	signerNotAlgorithmSigner   = "signer for %T does not implement AlgorithmSigner"
)
