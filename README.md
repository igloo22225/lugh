# yubikey-agent

yubikey-agent is a seamless ssh-agent for YubiKeys.

* **Easy to use.** A one-command setup, one environment variable, and it just runs in the background.
* **Indestructible.** Tolerates unplugging, sleep, and suspend. Never needs restarting.
* **Post-quantum.** Setup generates hybrid post-quantum keys.
* **Secure.** The classical key is generated on the YubiKey and can't be extracted. Every session requires the PIN, every login requires a touch. Setup takes care of PUK and management key.

Written in pure Go, it's based on [github.com/go-piv/piv-go](https://github.com/go-piv/piv-go) and [golang.org/x/crypto/ssh](https://golang.org/x/crypto/ssh).

![](https://user-images.githubusercontent.com/1225294/81489747-63a03b00-9247-11ea-923a-b7434bcf7fd1.png)

## Installation

The packages below install upstream yubikey-agent, which doesn't have the post-quantum keys described here. To get those, [build from source](#building-from-source).

### macOS

```
brew install yubikey-agent
brew services start yubikey-agent
yubikey-agent -setup # generate a new key on the YubiKey
```

Then add the following line to your `~/.zshrc` and restart the shell.

```
export SSH_AUTH_SOCK="$(brew --prefix)/var/run/yubikey-agent.sock"
```

### Linux

#### Arch

On Arch, use [the `yubikey-agent` package](https://aur.archlinux.org/packages/yubikey-agent/) from the AUR.

```
git clone https://aur.archlinux.org/yubikey-agent.git
cd yubikey-agent && makepkg -si

systemctl daemon-reload --user
sudo systemctl enable --now pcscd.socket
systemctl --user enable --now yubikey-agent

export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR}/yubikey-agent/yubikey-agent.sock"
```

#### NixOS / nixpkgs

On NixOS unstable and 20.09 (unreleased at time of writing), you can
add this to your `/etc/nixos/configuration.nix`:

```
services.yubikey-agent.enable = true;
```

This installs `yubikey-agent` and sets up a systemd unit to start
yubikey-agent for you.

On other systems using nix, you can also install from nixpkgs:

```
nix-env -iA nixpkgs.yubikey-agent
```

This installs the software but does *not* install a systemd unit.  You
will have to set up service management manually (see below).

#### Other systemd-based Linux systems

On other systemd-based Linux systems, follow [the manual installation instructions](systemd.md).

Packaging contributions are very welcome.

### FreeBSD

Install the [`yubikey-agent` port](https://svnweb.freebsd.org/ports/head/security/yubikey-agent/).

### Windows

Windows is supported via WSL. Testing has been performed on Ubuntu 22.04.5 / Debian Bookworm WSL instances; your mileage will vary for other ditributions.
Yubikeys are attached via [usbipd-win](https://github.com/dorssel/usbipd-win), which must be installed on the host prior to usage. WSL instances must be on kernel 5.10.60.1 or newer.

### Building from source

You need Go 1.27.3 and, on Linux, the PC/SC headers (`libpcsclite-dev` on Debian/Ubuntu).

From a checkout of this repository, run `make` for the software build or `make hardware` for [beta hardware](#hardware-mode-beta). Both produce `./yubikey-agent` and sign it with the hardened runtime on macOS.

To build or test directly with Go, use the commands for your variant.

Software:

```
go build .
go test ./...
```

Beta hardware:

```
go build -modfile=hardware.mod -tags=pivpqc .
go test -modfile=hardware.mod -tags=pivpqc ./...
```

On macOS, if you built directly with `go build`, sign the binary before running it. The hardened runtime prevents other processes from attaching or reading its memory:

```
codesign --force --sign - --options runtime yubikey-agent
```

## Post-quantum keys

On a fresh YubiKey, `yubikey-agent -setup` generates one hybrid SSH key on the base socket. A hybrid combines a classical key with a post-quantum one, so it stays secure as long as either half does.

* Firmware 5.7 and later get `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519).
* Firmware 4.3 to 5.6 get `ssh-mldsa87-p384` (ML-DSA-87 + ECDSA P-384).
* Firmware before 4.3 cannot generate new keys with this agent.

Both your SSH client and the server need to support the key type.

Use `yubikey-agent -dump` to print public keys again later. Setup never turns an existing standalone key into a hybrid; it generates fresh keys and asks for confirmation before replacing an occupied slot.

There are two ways to run the post-quantum half: in software on firmware before 6, and on the YubiKey itself on firmware 6 and later (beta hardware).

### Software mode

This is the default build. The classical key is generated on the YubiKey, as always. Setup stores the post-quantum seed on the YubiKey, and the computer reads it to perform post-quantum operations. For identities that require a PIN, setup encrypts the seed and the computer reads it after PIN verification. If you set `pin-policy: never` for a software-backed identity at setup, its seed is stored unencrypted and can be read without a PIN.

**A computer can copy the seed once it has access to it.** Only enter your PIN on a computer you trust. If you disable PIN protection, only plug the YubiKey into a computer you trust. Keep an independent backup key in case the YubiKey is lost or reset.

Everything the agent needs is stored on the YubiKey, so to use it on another machine, just plug it in.

### Hardware mode (beta)

Follow the [hardware build instructions](#building-from-source). This build keeps the post-quantum key on the YubiKey, so it can't be copied. It only does that on compatible development YubiKeys with firmware 6 or later, which are not generally available.

Moving from software to hardware mode should feel like a hardware upgrade. The commands, config files, and socket names are the same. On firmware 6 and later, neither build creates or serves software-backed post-quantum identities: use the hardware build, and replace existing software enrollments with `-setup` (yielding a new public key). On a fresh firmware 6 YubiKey, `-setup` puts ML-DSA-44 in the Signature slot (`9c`) and Ed25519 in Authentication (`9a`), still one identity on the base socket.

With a config, setup automatically places the post-quantum half of hybrid identities in a free standard slot, or an unused retired slot (`95` down to `82`) if all standard slots are occupied, and fails instead of falling back to software. Set `pq-slot` on an identity to choose a specific slot. See [config_example_hardware.yaml](config_example_hardware.yaml).

If setup is interrupted, rerun it with the same configuration (or without a config if you started that way). An interrupted hardware pair is regenerated in the same slots before it is published.

Some development YubiKeys report firmware version `0.0.1`. Only the hardware build can resolve the real version, so use that binary with them.

### Upgrading a key set up by upstream yubikey-agent

If your YubiKey was set up by upstream yubikey-agent, the agent keeps serving that key on the same socket. Run `yubikey-agent -setup` to add a hybrid key next to it: setup asks before generating it in a free slot, preferring `9c`, `9d`, and `9e` over the retired slots used by age-plugin-yubikey. The agent then serves the new key on the same socket path with `-pq` appended, for example `yubikey-agent.sock-pq`, without a config. [config_example_upstream.yaml](config_example_upstream.yaml) gives the same result with a config.

## Advanced topics

### Coexisting with other `ssh-agent`s

It's possible to configure `ssh-agent`s on a per-host basis.

For example to only use `yubikey-agent` when connecting to `example.com`, you'd add the following lines to `~/.ssh/config` instead of setting `SSH_AUTH_SOCK`.

```
Host example.com
    IdentityAgent /usr/local/var/run/yubikey-agent.sock
```

To use `yubikey-agent` for all hosts but one, you'd add the following lines instead. In both cases, you can keep using `ssh-add` to interact with the main `ssh-agent`.

```
Host example.com
    IdentityAgent $SSH_AUTH_SOCK

Host *
    IdentityAgent /usr/local/var/run/yubikey-agent.sock
```

### Configuration and multiple identities

Yubikeys contain at least 4 keyslots, with keys on firmware >= 4.0 having 24 keyslots. Identities are configured in the optional configuration file, passed with `-config` to both `-setup` and the agent:

```
attestation: false
identities:
  - name: ""
    algorithm: ssh-mldsa44-ed25519
    piv-slot: "9a"
  - name: kem
    algorithm: mlkem768x25519
    piv-slot: "9d"
```

`algorithm` is one of:

* `ssh-mldsa44-ed25519` or `ssh-mldsa87-p384`: a hybrid post-quantum SSH key.
* `ecdh-classical`: an existing P-256 key-agreement key (see [ECDH](#ecdh)).
* `mlkem768x25519` or `mlkem768p384`: hybrid post-quantum encryption keys, ML-KEM-768 paired with X25519 or P-384.

`piv-slot` is the slot for the classical key: `9a`, `9c`, `9d`, `9e`, or a retired slot `82` to `95` (quote them). Hybrids use it for their classical half. `pq-slot` (hardware mode only) puts the post-quantum half in a second slot. `touch-policy` (`always`, `never`, `cached`) and `pin-policy` (`once`, `always`, `never`) set key policies for newly generated hybrid keys; `skip-touch: true` is shorthand for `touch-policy: never` and suppresses notifications (existing keys keep their touch policy). `requires` (`pre57`, `ed25519`, `x25519`, `fips`, or `native-pq`) limits an identity to matching YubiKeys, so one file can serve several models. `fips` matches FIPS YubiKeys with firmware 5.7 or later; older tokens match `pre57`. With `requires`, the YubiKey must be plugged in when the agent starts.

Each identity gets its own socket: with `-l /opt/homebrew/var/run/yubikey-agent` and `name: main`, the socket is `/opt/homebrew/var/run/yubikey-agent-main`. `name: ""` uses the path itself, and omitting `name` uses the slot name (`Authentication`, `Signature`, ...). See [config_example.yaml](config_example.yaml).

An optional `emoji: 🔑` on an identity appears in its touch popup to help distinguish keys. Emoji are read from the config, so pass `-config` to the agent to see them.

Setup saves the layout on the YubiKey, so the agent works without the config file after that. To add identities, rerun `yubikey-agent -setup -config ...`: it shows what will change, keeps existing enrolled identities that match the config, and keeps everything not in the config. If a key really has to be replaced, it says so and asks you to type a confirmation. Check your SSH authorized keys and anything encrypted to that key first.

Default setup leaves the retired slots alone, since age-plugin-yubikey uses them. Automatic hardware PQ placement prefers standard slots and only uses unused retired slots (from `95` down to `82`) when no standard slot is free.

If you explicitly select a slot holding an external PIV hybrid with a different algorithm or policy, setup lists it as a replacement and asks for confirmation. This includes P-256 hybrids from age-plugin-yubikey. Setup does not overwrite shared or unknown PIV data. Replacing the key makes files encrypted only to the old identity unreadable; decrypt them or confirm you have another working recipient before proceeding.

The old `keyslots` config format is no longer accepted. Use `identities` with supported algorithms instead.

### Conflicts with `gpg-agent` and Yubikey Manager

`yubikey-agent` takes a persistent transaction so the YubiKey will cache the PIN after first use. Unfortunately, this makes the YubiKey PIV and PGP applets unavailable to any other applications, like `gpg-agent` and Yubikey Manager. Our upstream [is investigating solutions to this annoyance](https://github.com/go-piv/piv-go/issues/47).

If you need `yubikey-agent` to release its lock on the YubiKey, send it a hangup signal or use `ssh-add`'s "delete all identities" flag. Likewise, you might have to kill `gpg-agent` after use for it to release its own lock.

```
ssh-add -D
```

This does not affect the FIDO2 functionality.

### ECDH

While the agent is active, `yubikey-agent` holds a persistent transaction, necessitating that it be temporarily disabled for other applications (ex. [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey)) to function as expected.

For existing P-256 keys, ECDH requests should be sent using SSH agent flag `0x40000000`. Configure the keys as `ecdh-classical` identities.

ML-KEM identities answer decapsulation requests the same way, with flag `0x20000000` for `mlkem768x25519` and `0x10000000` for `mlkem768p384`. Hybrids return both shared secrets; combining them is up to the client.

### Changing PIN and PUK

Use YubiKey Manager to change the PIN and PUK.

`yubikey-agent -setup` sets the PUK to the same value as the PIN.

```
killall -HUP yubikey-agent
ykman piv access change-pin
ykman piv access change-puk
```

### Unblocking the PIN with the PUK

If the wrong PIN is entered incorrectly three times in a row, YubiKey Manager can be used to unlock it.

`yubikey-agent -setup` sets the PUK to the same value as the PIN.

```
ykman piv access unblock-pin
```

If the PUK is also entered incorrectly three times, the key is permanently irrecoverable. Reset the YubiKey PIV applet with `yubikey-agent -setup -really-delete-all-piv-keys`. Run it without provisioning options, then run `yubikey-agent -setup` separately to provision a new key.

### Key Attestations

Keys generated on-yubikey can receive an attestation certificate verifying that the key was generated on-device, the policy of the key (i.e. is touch required / is a pin required) and some details about the yubikey (serial, version, etc...).
The public key of the attestation certificate is the same public key provided by Yubikey-agent, allowing a third party to verify that a paticular key was generated in accordance with a paticular policy.

`yubikey-agent` can produce attestation information as base64-encoded certificates seperated by pipes. The first is the per-key certificate while the last is a per-device intermediate; a hybrid that's fully on the YubiKey has a certificate for each half. In software mode only the classical half is attested, not the post-quantum seed. Copies of the root certificate can be found on [Yubico's website](https://developers.yubico.com/PIV/Introduction/PIV_attestation.html).

Key attestation is toggled in the optional agent config:

```
# When true, attestation certificates are printed during -setup and -dump. Default: false.
attestation: true
```

With that config, you can also check attestations for standard OpenSSH keys offline. Put one `leaf|intermediate` pair per line in `pairs.txt` and the matching public keys in `keys.pub`. This checks each leaf against its intermediate and key, but not the intermediate against Yubico's root.

```
yubikey-agent -config config.yaml -verify-attestation pairs.txt -public-keys keys.pub
```

### Manual setup and technical details

`yubikey-agent` only officially supports YubiKeys set up with `yubikey-agent -setup`.

`yubikey-agent -setup` generates a random Management Key and [stores it in PIN-protected metadata](https://pkg.go.dev/github.com/go-piv/piv-go/piv?tab=doc#YubiKey.SetMetadata). The enrollment layout and software post-quantum seeds are stored in PIV data objects; `yubikey-agent -storage` shows how much space they use (firmware below 6).

### Alternatives

#### Native FIDO2

Recent versions of OpenSSH [support using FIDO2 tokens directly](https://buttondown.email/cryptography-dispatches/archive/cryptography-dispatches-openssh-82-just-works/). Since those are their own key type, they require server-side support, which has only recently reached Debian and [GitHub](https://www.yubico.com/blog/github-now-supports-ssh-security-keys/).

FIDO2 SSH keys by default don't require a PIN, and require a private key file, acting more like a second factor. `yubikey-agent` keys require a PIN by default and can be ported to a different machine simply by plugging in the YubiKey. (With recent enough tokens such as a YubiKey 5, a similar setup can be achieved by using the `verify-required` and `resident` options, after setting a YubiKey PIN with YubiKey Manager: the private key file will still be required, but it can be regenerated from the YubiKey.)

#### `gpg-agent`

`gpg-agent` can act as an `ssh-agent`, and it can use keys stored on the PGP applet of a YubiKey.

This requires a finicky setup process dealing with PGP keys and the `gpg` UX, and seems to lose track of the YubiKey and require restarting all the time. Frankly, I've also had enough of PGP and GnuPG.

#### `ssh-agent` and PKCS#11

`ssh-agent` can load PKCS#11 applets to interact with PIV tokens directly. There are two third-party PKCS#11 providers for YubiKeys (OpenSC and ykcs11) and one that ships with macOS (`man 8 ssh-keychain`).

The UX of this solution is poor: it requires calling `ssh-add` to load the PKCS#11 module and to unlock it with the PIN (as the agent has no way of requesting input from the client during use, a limitation that `yubikey-agent` handles with `pinentry`), and needs manual reloading every time the YubiKey is unplugged or the machine goes to sleep.

The ssh-agent that ships with macOS (which is pretty cool, as it starts on demand and is preconfigured in the environment) also has restrictions on where the `.so` modules can be loaded from. It can see through symlinks, so a Homebrew-installed `/usr/local/lib/libykcs11.dylib` won't work, while a hard copy at `/usr/local/lib/libykcs11.copy.dylib` will.

`/usr/lib/ssh-keychain.dylib` works out of the box, but only with RSA keys. Key generation is undocumented.

#### Secretive and SeKey

[Secretive](https://github.com/maxgoedjen/secretive) and [SeKey](https://github.com/sekey/sekey) are similar projects that use the Secure Enclave to store the private key and Touch ID for authorization. The Secure Enclave has so far a worse security track record compared to YubiKeys.

#### `pivy-agent`

[`pivy-agent`](https://github.com/joyent/pivy#using-pivy-agent) is part of a suite of tools to work with PIV tokens. It's similar to `yubikey-agent`, and inspired its design.

The main difference is that it requires unlocking via `ssh-add -X` rather than using a graphical pinentry, and it caches the PIN in memory rather than relying on the device PIN policy. It's also written in C.

`yubikey-agent` also aims to provide an even smoother setup process.
