#!/usr/bin/env bash
# Interactive, destructive release exercise. Production code is never patched.
# Do not run with bash -x: credentials belong only in the normal PIN prompts.
set +x
set -euo pipefail
umask 077
export LC_ALL=C

usage() {
    cat <<'HELP'
Usage: ./debug_and_test_yubikey_functionality.sh --serial SERIAL [options]

DESTRUCTIVE: use a disposable TEST YubiKey only. PIV reset removes ALL PIV
keys, certificates, PIN/PUK and management data, including other applications'
PIV identities. Other applets are not reset. Type RESET <serial> to proceed;
there is no automatic-yes option.

Options:
  --serial SERIAL          Required decimal serial, exactly one connected YubiKey
  --build software|hardware Build in scratch (default: software below firmware 6,
                           hardware on 6+ or with a native profile)
  --binary PATH            Test an existing current binary instead of building
                           the agent; mutually exclusive with --build
  --profile auto|p384|modern|native|native-p384
                           auto: P-384 on 4.3..5.6, modern on 5.7+, native on 6+
                           native-p384: hardware PQ with P-384 hybrids on 6+ / 0.0.1
                           FIPS models use P-384 hybrids (native-p384 on 6+); explicit modern is rejected
                           0.0.1 needs explicit native or native-p384 and a hardware build/binary;
                           independently confirm native capability first
  --keep-scratch           Retain the log, public snapshots, configs and build
  -h, --help               Print help without accessing hardware

Example: ./debug_and_test_yubikey_functionality.sh --serial 123456 --keep-scratch

Failure or remaining recovery state preserves scratch. Do not reset again or
delete unresolved backups; follow the printed setup-resume command with the same
card, isolated HOME and configuration. See docs/release-harness.md for setup,
coverage, prompts and log details.
HELP
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    if [[ -n ${log_file:-} ]]; then printf 'ERROR: %s\n' "$*" >> "$log_file"; fi
    exit 1
}
need() { command -v "$1" >/dev/null || die "Required command not found: $1"; }

serial= build= binary= profile=auto keep=false
while (($#)); do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --keep-scratch) keep=true; shift ;;
        --serial|--build|--binary|--profile)
            (($# >= 2)) && [[ -n $2 && $2 != --* ]] || die "Missing value for $1"
            case $1 in
                --serial) serial=$2 ;;
                --build) build=$2 ;;
                --binary) binary=$2 ;;
                --profile) profile=$2 ;;
            esac
            shift 2 ;;
        *) die "Unknown argument: $1 (see --help)" ;;
    esac
done
[[ $serial =~ ^[1-9][0-9]*$ ]] || die 'Provide --serial SERIAL (nonzero decimal; see --help).'
case $build in ''|software|hardware) ;; *) die 'Invalid --build.' ;; esac
case $profile in auto|p384|modern|native|native-p384) ;; *) die 'Invalid --profile.' ;; esac
[[ -z $build || -z $binary ]] || die '--build and --binary are mutually exclusive.'
[[ -t 0 ]] || die 'Interactive terminal stdin is required (stdout/stderr may be captured).'
( : </dev/tty ) || die 'A controlling terminal is required for agent approval/PIN prompts.'

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
real_home=${HOME:?HOME must be set}
gnupg_home=${GNUPGHOME:-$real_home/.gnupg}
scratch= log_file= agent_pid= active_config= firmware= model= reader= final_state='not modified'
is_fips=false is_native=false ykman_has_reader=false
stage=preflight check=preflight stage_index=-1
stage_names=('fresh setup' 'expand signing + KEM + classical P-384 + P-256 KEM' 'identical setup / idempotence' 'replace 9a signing with KEM' 'replace 9a KEM with signing')
stage_results=('NOT RUN' 'NOT RUN' 'NOT RUN' 'NOT RUN' 'NOT RUN')
preflight_status='NOT RUN' reset_status='NOT RUN'
coverage_gaps=('interruption/foreign-object/Iris-export/full-capacity testing: outside this linear release exercise')
success=false

log() { if [[ -n $log_file ]]; then printf '%s\n' "$*" >> "$log_file"; fi; }
detail() { check=$*; log "CHECK $check"; }
logged() { log "RUN $*"; "$@" >> "$log_file" 2>&1; }
begin() {
    stage=$1
    detail "$stage"
    local heading="=== $stage | $(date -u '+%Y-%m-%dT%H:%M:%SZ') ==="
    printf '\n%s\n' "$heading"
    log "$heading"
}
begin_stage() { stage_index=$((stage_index + 1)); begin "${stage_names[$stage_index]}"; }
finish_stage() { stage_results[$stage_index]=OK; log "PASS stage: $stage"; printf 'OK %s\n' "$stage"; }
pass() { log "PASS $*"; }
skip() { coverage_gaps+=("$*"); log "SKIP $*"; }

print_status_board() {
    local rc=$1 i status gap ok=0 failed=0 pending=0
    printf '\nPreflight: %s | Selected PIV reset: %s\n' "$preflight_status" "$reset_status"
    printf '\n=== Lifecycle status board ===\n'
    printf '%-7s %s\n' 'STATUS' 'STAGE'
    printf '%-7s %s\n' '------' '-----'
    for ((i=0; i<${#stage_names[@]}; i++)); do
        status=${stage_results[$i]}
        case $status in
            OK) ok=$((ok + 1)) ;;
            FAIL) failed=$((failed + 1)) ;;
            *) pending=$((pending + 1)) ;;
        esac
        printf '%-7s %s\n' "$status" "${stage_names[$i]}"
    done
    printf '\nTotals: %s OK | %s FAIL | %s NOT RUN\n' "$ok" "$failed" "$pending"
    if ((rc != 0 || failed != 0)); then
        printf 'Failed check: %s\n' "$check"
        printf 'Result: FAILED (exit %s); later stages were not run.\n' "$rc"
    else
        printf 'Result: OK — all five lifecycle stages and 21 crypto checks (exit 0).\n'
    fi
    for gap in "${coverage_gaps[@]}"; do printf 'SKIP %s\n' "$gap"; done
}

stop_agent() {
    local i
    if [[ -n $agent_pid ]]; then
        kill "$agent_pid" 2>/dev/null || true
        for ((i=0; i<50; i++)); do
            kill -0 "$agent_pid" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "$agent_pid" 2>/dev/null; then
            printf 'Test agent did not exit after TERM; stopping only our private agent PID %s.\n' "$agent_pid" >&2
            kill -KILL "$agent_pid" 2>/dev/null || true
        fi
        wait "$agent_pid" 2>/dev/null || true
        agent_pid=
    fi
}

finish() {
    local rc=$? entry retained_state=false
    trap - EXIT
    stop_agent
    if [[ $success != true ]]; then
        ((rc != 0)) || rc=1
        if ((stage_index >= 0)); then stage_results[$stage_index]=FAIL; fi
        if [[ $preflight_status == RUNNING ]]; then preflight_status=FAIL; fi
        if [[ $reset_status == RUNNING ]]; then reset_status=FAIL; fi
        log "FAIL $check (exit $rc)"
    fi
    if [[ -n $log_file ]] && command -v tee >/dev/null; then
        print_status_board "$rc" | tee -a "$log_file"
    else
        print_status_board "$rc"
    fi
    printf 'Serial: %s | firmware: %s | profile: %s | build: %s\n' "$serial" "$firmware" "$profile" "$build"
    printf 'Model: %s | FIPS model: %s\n' "$model" "$is_fips"
    printf 'Final observed key state: %s\n' "$final_state"
    if [[ -n $scratch ]]; then
        # Never remove an unresolved backup, including atomic-save temporary files.
        for entry in "$scratch/home/.ssh/"* "$scratch/home/.ssh/".[!.]*; do
            if [[ -e $entry || -L $entry ]]; then keep=true; retained_state=true; fi
        done
        if [[ $success != true || $keep == true ]]; then
            printf 'PRESERVED scratch: %s\n' "$scratch"
            printf 'Detailed log: %s\n' "$log_file"
            if [[ $retained_state == true ]]; then
                printf 'Files remain in isolated HOME/.ssh; scratch retained for inspection before further writes.\n'
            fi
            if [[ $success != true || $retained_state == true ]]; then
                printf 'Do not share recovery contents or delete unresolved backups. Do not rerun the reset script to hide a failure.\n'
            fi
            if [[ ( $success != true || $retained_state == true ) && -n $active_config ]]; then
                printf 'If setup was interrupted: reinsert the SAME card if needed, verify sole reader and serial first:\n'
                if [[ $ykman_has_reader == true ]]; then
                    printf '  ykman list\n  ykman list --readers\n  ykman --reader %q info\n' "$reader"
                else
                    printf '  ykman list\n  ykman list --readers\n  ykman --device %q info\n' "$serial"
                fi
                printf 'Then resume setup (not reset), keeping this HOME and configuration:\n'
                printf '  HOME=%q GNUPGHOME=%q GPG_TTY=%q %q -setup -config %q\n' \
                    "$scratch/home" "$gnupg_home" "${GPG_TTY:-}" "$binary" "$active_config"
                printf 'Recovery may finish a saved operation before applying the config; inspect -dump -config= before continuing.\n'
            fi
        else
            rm -rf -- "$scratch"
            printf 'Scratch and detailed log removed (use --keep-scratch to retain them); provisioned test identities remain on the card.\n'
        fi
    fi
    exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Outputs only public device information. A serial-only list misses inaccessible
# and serial-less devices, so require one normal list entry as well.
capture_public() {
    local output err_file=$scratch/cmd.err rc=0
    log "RUN $*"
    output=$("$@" 2> "$err_file") || rc=$?
    log "$output"
    if [[ -s $err_file ]]; then cat "$err_file" >> "$log_file"; fi
    # Keep successful repeated device diagnostics in the log. Failed public
    # stdout and stderr remain visible. Never reopen a caller's /dev/stderr
    # with tee, which could truncate a redirected file.
    if ((rc != 0)); then
        if [[ -n $output ]]; then printf '%s\n' "$output" >&2; fi
        if [[ -s $err_file ]]; then cat "$err_file" >&2; fi
    fi
    rm -f -- "$err_file"
    printf '%s\n' "$output"
    return "$rc"
}

check_card() {
    local devices serials readers info line val current_serial= current_firmware= current_model= context=$check
    detail "$context / sole device"
    devices=$(capture_public ykman list)
    [[ -n $devices && $devices != *$'\n'* && $devices != *'<access denied>'* ]] || die 'Need exactly one accessible YubiKey.'
    detail "$context / serial selection"
    serials=$(capture_public ykman list --serials)
    [[ $serials == "$serial" ]] || die "Connected serial does not uniquely match $serial."
    detail "$context / sole reader"
    readers=$(capture_public ykman list --readers)
    [[ -n $readers && $readers != *$'\n'* ]] || die 'Need exactly one PC/SC reader, including empty readers.'
    [[ -z $reader || $readers == "$reader" ]] || die 'PC/SC reader changed; stop and investigate.'
    reader=$readers
    # Force a PC/SC reader read on ykman 5.x; ykman 6+ removed --reader.
    detail "$context / reader identity"
    if [[ $ykman_has_reader == true ]]; then
        info=$(capture_public ykman --reader "$reader" info)
    else
        info=$(capture_public ykman --device "$serial" info)
    fi
    while IFS= read -r line; do
        case $line in
            'Serial number:'*)
                val=${line#Serial number:}
                val=${val#"${val%%[![:space:]]*}"}
                current_serial=${val%"${val##*[![:space:]]}"} ;;
            'Firmware version:'*)
                val=${line#Firmware version:}
                val=${val#"${val%%[![:space:]]*}"}
                current_firmware=${val%"${val##*[![:space:]]}"} ;;
            'Device type:'*)
                val=${line#Device type:}
                val=${val#"${val%%[![:space:]]*}"}
                current_model=${val%"${val##*[![:space:]]}"} ;;
        esac
    done <<< "$info"
    [[ $current_serial == "$serial" ]] || die 'PC/SC reader serial mismatch.'
    [[ $current_firmware =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-](alpha|beta|rc)\.[0-9]+)?$ ]] || die "Unknown firmware ($current_firmware); refuse before mutation."
    [[ -z $firmware || $current_firmware == "$firmware" ]] || die 'Reported firmware changed.'
    [[ -n $current_model ]] || die 'Missing public device model; refuse before mutation.'
    [[ -z $model || $current_model == "$model" ]] || die 'Reported device model changed.'
    firmware=$current_firmware
    model=$current_model
    # Use ykman's public model name, not firmware numbers or app approval state.
    case $model in *FIPS*) is_fips=true ;; *) is_fips=false ;; esac
    pass "$context: sole reader and serial $serial verified"
    detail "$context"
}

confirm() {
    local expected=$1 answer
    log "Confirmation required: $expected"
    printf '\nType exactly "%s" to continue: ' "$expected"
    IFS= read -r answer || die 'Confirmation input ended.'
    [[ $answer == "$expected" ]] || die 'Confirmation declined; stopped.'
}

agent() {
    HOME="$scratch/home" GNUPGHOME="$gnupg_home" "$binary" "$@"
}

# Setup prints PIN prompts without a newline, so a line-buffered filter (or
# redirecting its output to the log) would strand the operator. Forward every
# character immediately except the body of a standalone public-key line.
# Only stdout/stderr passes here: stdin stays the terminal, with the agent
# handling password echo. /dev/tty confirmations and pinentry remain direct.
show_setup_output() {
    local char line= rest
    while IFS= read -r -n 1 char; do
        if [[ -z $char ]]; then
            printf '\n'
            log "$line"
            line=
            continue
        fi
        line+=$char
        printf '%s' "$char"
        case $line in
            'ssh-mldsa44-ed25519 '|'ssh-mldsa87-p384 '|'mlkem768x25519 '|'mlkem768p256 '|'mlkem768p384 '|'ecdsa-sha2-nistp384 ')
                rest=
                IFS= read -r rest || true
                log "$line$rest"
                printf '[public key saved in run.log]\n'
                line= ;;
        esac
    done
    if [[ -n $line ]]; then log "$line"; fi
}

# These explicit profiles are intentionally small, with no YAML parsing. Native
# PQ slots are pinned outside the classical slots, including on first setup.
identity() {
    local name=$1 algorithm=$2 slot=$3 pqslot=${4:-}
    printf '  - name: %s\n    algorithm: %s\n    piv-slot: "%s"\n' "$name" "$algorithm" "$slot"
    printf '    pin-policy: once\n    touch-policy: always\n'
    if [[ $algorithm == ecdsa-sha2-nistp384 ]]; then
        printf '    allow-non-pq: true\n'
    elif [[ $is_native == true ]]; then
        printf '    pq-slot: "%s"\n' "$pqslot"
    fi
}

sibling_roles=(control kem p384 kemp256)
sibling_identities() {
    identity control "$sign_alg" 9c 94
    identity kem "$kem_alg" 9d 93
    identity p384 ecdsa-sha2-nistp384 82
    identity kemp256 mlkem768p256 83 92
}

write_configs() {
    { printf 'attestation: false\nidentities:\n'; identity main "$sign_alg" 9a 95; } > "$scratch/fresh.yaml"
    {
        cat "$scratch/fresh.yaml"
        sibling_identities
    } > "$scratch/expanded.yaml"
    {
        printf 'attestation: false\nidentities:\n'
        identity main "$kem_alg" 9a 95
        sibling_identities
    } > "$scratch/replaced.yaml"
    printf '\nLab policies: PIN once, touch ALWAYS. Touch when prompted.\n'
    for config in fresh expanded replaced; do
        log "$config.yaml:"
        cat "$scratch/$config.yaml" >> "$log_file"
    done
}

setup() {
    local entry
    active_config=$1
    detail "setup $stage"
    check_card
    final_state="setup in progress during $stage; completion not yet verified"
    log "RUN agent -setup -config $active_config"
    agent -setup -config "$active_config" 2>&1 | show_setup_output
    detail "recovery cleanup after $stage"
    for entry in "$scratch/home/.ssh/"* "$scratch/home/.ssh/".[!.]*; do
        [[ ! -e $entry && ! -L $entry ]] || die 'Setup returned with recovery state still present; preserve it and investigate.'
    done
}

# -dump can print ERROR/UNUSED and still exit zero. Require exactly one valid
# public key of the expected type per identity, not merely a successful process.
extract_key() {
    local dump=$1 label=$2 expected=$3 output=$4 line key type blob extra count=0 digest
    while IFS= read -r line; do
        if [[ $line == *"($label): "* ]]; then
            key=${line#*): }
            read -r type blob extra <<< "$key"
            [[ $type == "$expected" && $blob =~ ^[A-Za-z0-9+/]+={0,2}$ && -z $extra ]] || die "Missing/invalid key for $label."
            printf '%s %s\n' "$type" "$blob" > "$output"
            count=$((count + 1))
        fi
    done < "$dump"
    [[ $count == 1 ]] || die "Expected one public key for $label, got $count."
    digest=$(printf '%s' "$blob" | openssl base64 -d -A | openssl dgst -sha256 -binary | openssl base64 -A)
    printf '%s: SHA256:%s\n' "$label" "${digest%=}"
    pass "$check: $expected SHA256:${digest%=}"
}

snapshot() {
    local name=$1 main_alg=$2 count=$3
    detail "public snapshot $name"
    check_card
    # Configless dump also tests that the layout was durably saved on the token.
    agent -dump -config= 2>> "$log_file" | tee "$scratch/$name.dump" >> "$log_file"
    detail "public snapshot $name/main"
    extract_key "$scratch/$name.dump" "$main_label" "$main_alg" "$scratch/$name.main.pub"
    if [[ $count == 5 ]]; then
        detail "public snapshot $name/control"
        extract_key "$scratch/$name.dump" "$control_label" "$sign_alg" "$scratch/$name.control.pub"
        detail "public snapshot $name/kem"
        extract_key "$scratch/$name.dump" "$kem_label" "$kem_alg" "$scratch/$name.kem.pub"
        detail "public snapshot $name/p384"
        extract_key "$scratch/$name.dump" "$p384_label" ecdsa-sha2-nistp384 "$scratch/$name.p384.pub"
        detail "public snapshot $name/kemp256"
        extract_key "$scratch/$name.dump" "$kemp256_label" mlkem768p256 "$scratch/$name.kemp256.pub"
    fi
    final_state="$name: $count public identities read; 9a=$main_alg"
}

storage() {
    local name=$1 rc=0
    [[ $is_native != true ]] || return 0
    detail "storage $name"
    check_card
    printf 'Checking %s storage (PIN may be requested)...\n' "$name"
    # Storage's PIN prompt is on stderr; keep that stream live. Its stdout is
    # the report, which is compared separately from the prompt/diagnostics.
    agent -storage 2>&1 > "$scratch/$name.storage" | show_setup_output >&2 || rc=$?
    cat "$scratch/$name.storage" >> "$log_file"
    ((rc == 0)) || return "$rc"
    pass "$name storage report (scanned lower bound, not exact free space)"
}

same_key() {
    detail "public identity $3: $1 -> $2"
    cmp -s "$scratch/$1.$3.pub" "$scratch/$2.$3.pub" || die "$3 changed unexpectedly between $1 and $2."
    pass "$3 public identity preserved: $1 -> $2"
}

changed_key() {
    detail "public identity main changed: $1 -> $2"
    if cmp -s "$scratch/$1.main.pub" "$scratch/$2.main.pub"; then die 'Replacement left the old public identity unchanged.'; fi
    pass "9a public identity changed: $1 -> $2"
}

crypto() {
    local name=$1 role socket i
    shift
    detail "crypto $name"
    check_card
    # Launch the binary directly: $! must be its PID, not a background function's
    # subshell (killing that subshell could leave a card-locking orphan behind).
    HOME="$scratch/home" GNUPGHOME="$gnupg_home" "$binary" -l "$scratch/sock" -config= >> "$log_file" 2>&1 &
    agent_pid=$!
    for role in "$@"; do
        detail "crypto $name/$role"
        socket=$scratch/sock-$role
        for ((i=0; i<50; i++)); do
            kill -0 "$agent_pid" 2>/dev/null || die 'Test agent exited before readiness.'
            [[ ! -S $socket ]] || break
            sleep 0.1
        done
        [[ -S $socket ]] || die 'Test agent did not create its socket within 5 seconds.'
        printf 'Verifying %s/%s: use PIN entry normally and touch when requested (3 minute deadline).\n' "$name" "$role"
        logged "$scratch/yubikeyverify" "$socket" "$scratch/$name.$role.pub"
        pass "$name/$role crypto verified against saved public identity"
    done
    stop_agent
}

preflight_status=RUNNING
need mktemp
tmp_base=${TMPDIR:-/tmp}
tmp_base=${tmp_base%/}
scratch=$(mktemp -d "${tmp_base:-/tmp}/yubikey-test.XXXXXX")
log_file=$scratch/run.log
: > "$log_file"
printf 'Detailed log: %s\n' "$log_file"
[[ ${#scratch} -lt 80 ]] || die 'Scratch path too long for portable UNIX sockets; rerun with TMPDIR=/tmp.'
begin preflight
for tool in ykman go git openssl tee cmp mktemp date tty locale; do need "$tool"; done
# Keep parsed diagnostics in English, but do not pass the ASCII-only C locale
# to pinentry-curses: the agent's Unicode prompt fails with
# "S ERROR curses.dialog_create_copy 83886246" before it can ask for a PIN.
# Probe rather than assuming C.UTF-8 exists (notably on macOS).
for utf8_locale in C.UTF-8 en_US.UTF-8; do
    if [[ $(LC_ALL="$utf8_locale" locale charmap 2>/dev/null) == UTF-8 ]]; then
        export LC_ALL="$utf8_locale"
        break
    fi
done
[[ $LC_ALL != C ]] || die 'No supported UTF-8 locale; install C.UTF-8 or en_US.UTF-8 before testing.'
printf 'Test locale: %s (UTF-8 PIN prompts)\n' "$LC_ALL"
log "Test locale: $LC_ALL"
detail 'preflight build environment'
{
    printf 'Host: '; uname -a
    case $(uname -s) in
        Darwin) sw_vers ;;
        Linux)
            if command -v pcscd >/dev/null; then pcscd --version; fi
            if command -v pkg-config >/dev/null; then
                printf 'pkg-config: '; pkg-config --version
                if pkg-config --exists libpcsclite; then
                    printf 'libpcsclite: '; pkg-config --modversion libpcsclite
                fi
            fi ;;
    esac
    printf 'Bash: %s\n' "$BASH_VERSION"
    ykman --version
    go version
    openssl version
    printf 'Checkout: %s\n' "$repo"
    git -C "$repo" rev-parse HEAD
    git -C "$repo" status --short
} >> "$log_file" 2>&1
while IFS= read -r help_line; do
    case $help_line in
        *'--reader '*|*'--reader='*|*'--reader') ykman_has_reader=true; break ;;
    esac
done <<< "$(ykman --help 2>&1 || true)"
printf 'Never enable shell tracing, raw APDU logs or ykman TRAFFIC logging.\n'
# Avoid wiping a card for which the real user has unresolved recovery state.
detail 'preflight recovery state'
for backup in "$real_home/.ssh/lugh-piv-objects-$serial" "$real_home/.ssh/lugh-piv-objects-$serial.tmp"; do
    [[ ! -e $backup && ! -L $backup ]] || die "Existing recovery state at $backup; resolve it before testing. Contents not read."
done
detail 'preflight card selection'
check_card
detail 'preflight profile compatibility'
if [[ $is_fips == true && $profile == modern ]]; then
    die 'Explicit modern profile uses X25519, unsupported on FIPS; use auto/p384 (native-p384 on 6+). Refused BEFORE PIV reset.'
fi
base_firmware=${firmware%%-*}
IFS=. read -r major minor patch _ <<< "$base_firmware"
major=$((10#$major)); minor=$((10#$minor)); patch=$((10#$patch))
base_firmware="$major.$minor.$patch"
if [[ $base_firmware == 0.0.1 ]]; then
    [[ $profile == native || $profile == native-p384 ]] || die '0.0.1 is unresolved: confirm native capability independently, then use --profile native or --profile native-p384 with --build hardware (or a hardware --binary).'
    printf 'DEVELOPMENT: %s profile explicitly requested; real firmware is not resolved by this script.\n' "$profile"
elif ((major < 4 || (major == 4 && minor < 3))); then
    die 'Firmware before 4.3 cannot generate current keys; refused BEFORE PIV reset.'
elif ((major >= 6)); then
    if [[ $profile == auto ]]; then
        if [[ $is_fips == true ]]; then profile=native-p384; else profile=native; fi
    elif [[ $profile != native && $profile != native-p384 ]]; then
        die 'Firmware 6+ requires the native or native-p384 profile.'
    fi
elif [[ $profile == native || $profile == native-p384 ]]; then
    die 'Native profiles require firmware 6+ (or explicitly asserted development hardware).'
elif [[ $profile == auto ]]; then
    if [[ $is_fips == true ]] || ((major < 5 || (major == 5 && minor < 7))); then
        profile=p384
    else
        profile=modern
    fi
fi
if [[ $profile == modern ]] && ((major < 5 || (major == 5 && minor < 7))); then
    die 'Modern curves require firmware 5.7+.'
fi
if [[ $profile == native || $profile == native-p384 ]]; then
    is_native=true
fi
sign_alg=ssh-mldsa44-ed25519 kem_alg=mlkem768x25519
if [[ $profile == p384 || $profile == native-p384 || $is_fips == true ]]; then
    sign_alg=ssh-mldsa87-p384
    kem_alg=mlkem768p384
fi
main_label='Authentication / main' control_label='Signature / control' kem_label='KeyManagement / kem' p384_label='Retired(82) / p384'
kemp256_label='Retired(83) / kemp256'
if [[ $is_native == true ]]; then
    # Native identities are printed under their PQ slot; classical halves are
    # component-only and deliberately absent from the public identity dump.
    # Standalone classical P-384 stays on its classical slot (82).
    main_label='Retired(95) / main' control_label='Retired(94) / control' kem_label='Retired(93) / kem'
    kemp256_label='Retired(92) / kemp256'
fi

detail 'preflight isolated HOME'
mkdir -p "$scratch/home/.ssh"
# The pinentry library reads $HOME/.gnupg/gpg-agent.conf, ignoring GNUPGHOME.
if [[ -d $real_home/.gnupg ]]; then ln -s "$real_home/.gnupg" "$scratch/home/.gnupg"; fi
export GPG_TTY
GPG_TTY=$(tty)
printf 'Isolated agent HOME: %s/home; real ~/.gnupg linked if present. GNUPGHOME and UI environment retained.\n' "$scratch"
detail 'preflight agent build'
if [[ -n $binary ]]; then
    [[ -f $binary && -x $binary ]] || die '--binary must name an executable file.'
    cp -- "$binary" "$scratch/lugh"
else
    if [[ -z $build ]]; then
        if [[ $is_native == true ]]; then build=hardware; else build=software; fi
    fi
    [[ $is_native != true || $build == hardware ]] || die 'Native PQ requires --build hardware.'
    if [[ $build == hardware ]]; then
        (cd "$repo" && logged go build -mod=readonly -modfile=hardware.mod -tags=pivpqc -o "$scratch/lugh" .)
    else
        (cd "$repo" && logged go build -mod=readonly -o "$scratch/lugh" .)
    fi
    if [[ $(uname -s) == Darwin ]]; then
        need codesign
        logged codesign --force --sign - --options runtime "$scratch/lugh"
    fi
fi
binary=$scratch/lugh
printf '\nExact binary: %s\n' "$binary"
detail 'preflight agent identification'
openssl dgst -sha256 "$binary" | tee -a "$log_file"
logged go version -m "$binary"
"$binary" -help 2>&1 | tee "$scratch/binary-help" >> "$log_file"
help_text=$(< "$scratch/binary-help")
[[ $help_text == *'PIV storage:'* ]] || die 'Binary does not expose the expected current CLI.'
actual_build=software
if [[ $help_text == *'On-token PQ requires compatible firmware 6+'* ]]; then actual_build=hardware; fi
[[ -z $build || $build == "$actual_build" ]] || die 'Built binary does not match requested build flavor.'
build=$actual_build
[[ $is_native != true || $build == hardware ]] || die 'Selected binary is not hardware-enabled; refused BEFORE reset.'
printf '\nBuilding crypto verifier from the checkout (no device access)...\n'
detail 'preflight verifier build'
if [[ $build == hardware ]]; then
    (cd "$repo" && logged go build -mod=readonly -modfile=hardware.mod -tags=pivpqc -o "$scratch/yubikeyverify" ./internal/testutil/yubikeyverify)
else
    (cd "$repo" && logged go build -mod=readonly -o "$scratch/yubikeyverify" ./internal/testutil/yubikeyverify)
fi
detail 'preflight verifier identification'
logged openssl dgst -sha256 "$scratch/yubikeyverify"
logged go version -m "$scratch/yubikeyverify"
logged "$scratch/yubikeyverify" -help
printf 'Selected profile: %s | actual build: %s | firmware: %s\n' "$profile" "$build" "$firmware"
printf 'Selected model: %s | FIPS model: %s | signing: %s | KEM: %s, mlkem768p256 | classical: ecdsa-sha2-nistp384\n' "$model" "$is_fips" "$sign_alg" "$kem_alg"
write_configs
pass 'preflight and build identification'
preflight_status=OK

begin 'PIV RESET'
reset_status=RUNNING
printf 'WARNING: ALL PIV keys, certificates, PIN/PUK and management data will be lost.\n'
printf 'This includes other applications\x27 PIV identities. Only use a disposable TEST card.\n'
printf 'Other applets will not be reset. Do not swap cards during any operation.\n'
detail 'reset confirmation'
confirm "RESET $serial"
detail 'selected PIV reset'
check_card
final_state='PIV reset attempted; outcome not yet verified'
# --force bypasses only ykman's generic yes/no AFTER our serial-specific approval.
# Filter factory credentials before either display or logging; retain errors too.
ykman --device "$serial" piv reset --force 2>&1 | while IFS= read -r line; do
    trimmed=${line#"${line%%[![:space:]]*}"}
    case $trimmed in
        'PIN:'*|'PUK:'*|'Management Key:'*) line='[factory credential line omitted]' ;;
    esac
    printf '%s\n' "$line"
    log "$line"
done
final_state='PIV reset completed; no test identities yet'
pass 'selected PIV reset'
reset_status=OK
printf 'Setup will prompt for your new PIN. No PIN is supplied by this script.\n'
printf 'For pre-5.4.3 inventory questions, this freshly reset PIV contains only test objects: No is appropriate.\n'
printf 'Never automatically approve oversized-Iris export; review any such prompt independently.\n'

if [[ $is_native == true ]]; then
    skip 'storage and storage idempotence: firmware 6+/unresolved development firmware unsupported by -storage'
    printf 'Storage coverage: skipped on native firmware.\n'
else
    printf 'Storage coverage: expanded/repeated only; no fresh/replacement storage reports.\n'
fi

begin_stage
setup "$scratch/fresh.yaml"
snapshot fresh "$sign_alg" 1
pass 'fresh enrollment and saved public identity'
crypto fresh main
finish_stage

begin_stage
printf 'This adds signing control (9c), KEM control (9d), standalone classical P-384 (82), and P-256 KEM (83).\n'
printf 'Review and answer the agent\x27s non-PQ confirmation (YESNONPQ) below.\n'
setup "$scratch/expanded.yaml"
snapshot expanded "$sign_alg" 5
storage expanded
same_key fresh expanded main
pass 'expansion to five identities (including classical P-384 and P-256 KEM)'
crypto expanded main "${sibling_roles[@]}"
finish_stage

begin_stage
setup "$scratch/expanded.yaml"
snapshot repeated "$sign_alg" 5
storage repeated
for role in main "${sibling_roles[@]}"; do same_key expanded repeated "$role"; done
if [[ $is_native != true ]]; then
    detail 'storage equality expanded -> repeated'
    cmp -s "$scratch/expanded.storage" "$scratch/repeated.storage" || die 'Storage report changed on identical setup.'
    pass 'identical setup storage unchanged (one repeat; not allocator/free-space proof)'
fi
pass 'idempotent setup'
crypto repeated main "${sibling_roles[@]}"
finish_stage

begin_stage
printf 'This overwrites the 9a test signing identity; signing (9c), KEM (9d), classical P-384 (82), and P-256 KEM (83) must remain unchanged.\n'
if [[ $is_native == true ]]; then printf 'The 9a PQ half in slot 95 is also replaced.\n'; fi
printf 'Review and answer the agent\x27s explicit replacement approval below.\n'
setup "$scratch/replaced.yaml"
snapshot replaced "$kem_alg" 5
for role in "${sibling_roles[@]}"; do same_key repeated replaced "$role"; done
pass 'signing -> KEM replacement'
crypto replaced main "${sibling_roles[@]}"
finish_stage

begin_stage
printf 'This destroys the 9a test KEM recipient. Data encrypted only to it becomes unrecoverable.\n'
printf 'Review and answer the agent\x27s explicit replacement approval below.\n'
setup "$scratch/expanded.yaml"
snapshot restored "$sign_alg" 5
changed_key fresh restored
for role in "${sibling_roles[@]}"; do same_key replaced restored "$role"; done
pass 'KEM -> fresh signing replacement'
crypto restored main "${sibling_roles[@]}"
finish_stage
printf 'Final keys: 9a signing (new), 9c signing control, 9d KEM control, 82 classical P-384 control, 83 P-256 KEM control; PIN once / touch always.\n'
success=true
