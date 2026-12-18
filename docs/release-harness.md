# Interactive release harness

`debug_and_test_yubikey_functionality.sh` exercises a **disposable test YubiKey**.
It resets the entire PIV applet, including other applications' PIV identities,
PIN/PUK and management data. Other applets are not reset. Keep only the selected
card/reader connected and stop competing card clients before running it.

```sh
./debug_and_test_yubikey_functionality.sh --help
./debug_and_test_yubikey_functionality.sh --serial SERIAL --keep-scratch
```

The harness builds the agent (or copies `--binary PATH`) and builds the verifier
before requesting the exact `RESET SERIAL` confirmation. Run `--help` for build
and firmware profile options.

Requirements: Bash 3.2+, ykman 5.x or 6.x (with `list --readers` and `--reader info` or `--device info`), a
working PC/SC service and CCID reader, Go 1.27.3+, OpenSSL, Git, standard Unix
utilities and a UTF-8 locale (`C.UTF-8` or `en_US.UTF-8`). Linux builds need the
README's PC/SC headers; macOS builds also need codesign. A Go build is required
even with `--binary`, for the verifier.

Interactive stdin and a controlling terminal are required; stdout and stderr may
be captured. PIN entry, touch requests, inventory questions, the `YESNONPQ`
classical P-384 confirmation and replacement approvals remain interactive. The harness selects a UTF-8 locale for Unicode
PIN prompts. It isolates the agent's HOME, but links the real `~/.gnupg` if
present: the pinentry library reads `$HOME/.gnupg/gpg-agent.conf` even when
`GNUPGHOME` is set. The agent uses the existing GNUPGHOME or defaults to the real
`~/.gnupg`; display and XDG settings are retained. Custom PIN helpers using other
HOME-relative files may need adjustment.
The harness passes each stage's config to `-setup` and uses `-config=` for `-dump` and the daemon to ignore your default config.

## Five stages, five identities, twenty-one cryptographic checks

| Stage | Checked operations | Public identity assertions |
| --- | --- | --- |
| Fresh signing enrollment | main signing | Read independently without a config |
| Expand with signing, KEM, classical P-384 and P-256 KEM controls | main/control/p384 signing, kem/kemp256 decapsulation | main unchanged |
| Identical setup | main/control/p384 signing, kem/kemp256 decapsulation | All five unchanged |
| Replace main signing with KEM | main/kem/kemp256 decapsulation, control/p384 signing | All four siblings unchanged; main has KEM type |
| Replace main KEM with signing | main/control/p384 signing, kem/kemp256 decapsulation | All four siblings unchanged; new main differs from original signing key |

That is **8 hybrid signatures, 9 hybrid decapsulations, and 4 classical P-384 signatures**.
Each stage gets an independent configless `-dump` and one daemon shared by its identity sockets.
The verifier requires exactly one identity on each socket, matches it to the saved public
key, and checks both signature components for hybrid signing, the combined shared
secret for decapsulation, or the ECDSA signature for standalone classical P-384 (`ecdsa-sha2-nistp384`).
Each operation has a three-minute deadline for PIN entry and touch; policies
are PIN-once and touch-always.

On firmware 6+ (or development firmware 0.0.1), `--profile native` exercises
Ed25519/X25519 hardware PQ hybrids (P-384 hybrids on FIPS models) and
`--profile native-p384` explicitly exercises hardware PQ with P-384 hybrids
(`ssh-mldsa87-p384` and `mlkem768p384`) on any 6+ / 0.0.1 token. Every profile
also enrolls standalone classical P-384 in retired slot 82 and `kemp256`
(`mlkem768p256`) in retired slot 83, paired with PQ slot 92 in native mode.

Storage is scanned **only after expansion and identical setup**, and the two
reports must match. Reports are scanned lower bounds, not exact free-space
measurements or proof of allocator correctness. Storage and its equality check
are skipped for native profiles (`native` / `native-p384`, firmware 6+ or development firmware 0.0.1).

## Output, logs and failures

The final board contains one result per lifecycle stage: **OK**, **FAIL**, or
**NOT RUN**. Preflight/reset status and coverage gaps are reported separately.
An interrupted stage names the exact failed check, for example
`crypto expanded/kem` or `storage equality expanded -> repeated`; completed
stages remain OK and later stages remain NOT RUN.

Normal output shows progress and public-key fingerprints. Full public keys,
configs, build metadata, repeated reader/serial diagnostics, agent output and
individual subcheck results are retained in **`SCRATCH/run.log`**. Standalone
public-key lines from setup are abbreviated, but its other output is forwarded
immediately, including prompts without a trailing newline. Storage's PIN prompt
also remains visible. The harness records command output, not terminal input or
pinentry's terminal UI; PINs and recovery-file contents are not recorded. It does
not enable raw APDU or ykman TRAFFIC logging; never run it with shell tracing.

The log path is printed when created and again when preserved. Failure and
`--keep-scratch` retain the log, binaries, configs, public snapshots and isolated
HOME. Ordinary success removes scratch and its log. Remaining recovery state
always prevents deletion. After an interrupted setup, follow the printed resume
command using the same card, isolated HOME and configuration. Do not reset again
or delete unresolved recovery files to hide the failure.

If files appear in the isolated HOME's `.ssh` directory after setup, even an
otherwise successful run retains scratch and prints inspection/resume guidance.
Successful stage checks do not resolve an unexpected recovery file.

Sole-device, sole-reader and exact-serial checks run before reset, setup, each
dump, each storage scan and each daemon start. The CLI has no serial selector,
so these checks cannot prevent a physical swap racing an operation; never swap
the card during the run.

This linear exercise does not qualify physical interruptions, foreign-object
inventory, oversized-Iris export, full capacity or third-party OpenSSH
interoperability. Its final state is five test identities: new signing main in
9a, signing control in 9c, KEM control in 9d, standalone classical P-384 in 82,
and P-256 KEM in 83. In native mode the four hybrids also use paired PQ slots.

## Hardware-free regression checks

```sh
bash -n debug_and_test_yubikey_functionality.sh
go test -mod=readonly ./internal/testutil/yubikeyverify
go test -mod=readonly -modfile=hardware.mod -tags=pivpqc ./internal/testutil/yubikeyverify
```

The Go tests cover verifier behavior without hardware. Firmware qualification
still requires the physical-key run; no hybrid-enabled OpenSSH is needed.
