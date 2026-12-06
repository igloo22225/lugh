# yubikey-agent

yubikey-agent is a seamless ssh-agent for YubiKeys.

* **Easy to use.** A one-command setup, one environment variable, and it just runs in the background.
* **Indestructible.** Tolerates unplugging, sleep, and suspend. Never needs restarting.
* **Post-quantum.** Setup generates a hybrid post-quantum SSH key by default, and classical keys keep working for servers that need them.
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

```
make
```

This builds `./yubikey-agent`. Use `make` rather than `go build`: it adds a small file with PIV data-object support to a temporary copy of the pinned `piv-go` (see [contrib/piv-object-overlay](contrib/piv-object-overlay)), without touching `go.mod` or your module cache. This temporary workaround avoids maintaining a `piv-go` fork until upstream supports arbitrary PIV data objects and native PQ. A plain `go build` produces an agent that can't read or write post-quantum enrollments. On macOS, `make` also re-signs the binary with the hardened runtime (`codesign --force --sign - --options runtime yubikey-agent`) to stop other processes from attaching or reading its memory; sign the same way if you build it another way. Run the tests the same way.

```
go run ./contrib/piv-object-overlay test ./...
```

## Post-quantum keys

On a fresh YubiKey, `yubikey-agent -setup` generates one hybrid SSH key on the base socket. A hybrid combines a classical key with a post-quantum one, so it stays secure as long as either half does.

* Firmware 5.7 and later get `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519).
* Firmware 4.3 to 5.6 get `ssh-mldsa87-p384` (ML-DSA-87 + ECDSA P-384). Mainline OpenSSH doesn't support this one.
* Older firmware has no default; use a config with `ssh-classical` (P-384, or P-256 before firmware 4.0). As in original yubikey-agent, setup on these keys only spots existing keys by their certificate.

Both your SSH client and the server need to support the key type. If they don't, configure an `ssh-classical` identity instead (see [Configuration](#configuration-and-multiple-identities)).

Setup doesn't replace or migrate existing keys unless you approve it. If the Authentication slot already has a key, such as one made by original `yubikey-agent -setup`, it's kept and keeps working. Use `yubikey-agent -dump` to print the public keys again later.

There are two ways to run the post-quantum half: in software, which works with any supported YubiKey, and on the YubiKey itself, which needs beta hardware.

### Software mode

This is what `make` builds. The classical key is generated on the YubiKey, as always. The post-quantum key is a seed that setup encrypts and stores on the YubiKey, next to the classical key. After you unlock the YubiKey with your PIN, the computer reads the seed and does the post-quantum math.

**Only enter your PIN on a computer you trust: it could copy the post-quantum half of the key.** Keep an independent backup key in case the YubiKey is lost or reset.

Everything the agent needs is stored on the YubiKey, so to use it on another machine, just plug it in.

### Hardware mode (beta)

```
make hardware
```

This build also applies [beta-piv.patch](contrib/piv-object-overlay/beta-piv.patch) to the temporary `piv-go` copy (it needs Git) and keeps the post-quantum key on the YubiKey, so it can't be copied. It only does that on compatible non-FIPS development YubiKeys with firmware 6 or later, which are not generally available. Test it with `go run ./contrib/piv-object-overlay -hardware test ./...`.

Moving from software to hardware mode should feel like a hardware upgrade. The commands, config files, and socket names are the same, and the hardware build keeps serving software enrollments. On a fresh firmware 6 YubiKey, `-setup` puts ML-DSA-44 in the Signature slot (`9c`) and Ed25519 in Authentication (`9a`), still one identity on the base socket. Setup never moves an enrolled key between software and hardware, so you'll get a new public key to add to your servers, just like with a new YubiKey.

With a config, setup picks a free standard slot for the post-quantum half of `ssh-mldsa44-ed25519`, `mlkem768x25519`, and `mlkem768` identities, and falls back to software if there isn't one. Set `pq-slot` on an identity to require hardware in that slot, or `auto-pq: false` to turn automatic placement off. See [config_example_hardware.yaml](config_example_hardware.yaml).

Some development YubiKeys report firmware version `0.0.1`. Only the `make hardware` build can resolve the real version, so use that binary with them.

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
  - name: classic
    algorithm: ssh-classical
    piv-slot: "9c"
  - name: kem
    algorithm: mlkem768x25519
    piv-slot: "9d"
```

`algorithm` is one of:

* `ssh-classical`: a classical SSH key, as in original yubikey-agent.
* `ssh-mldsa44-ed25519` or `ssh-mldsa87-p384`: a hybrid post-quantum SSH key.
* `ecdh-classical`: a classical key-agreement key (see [ECDH](#ecdh)).
* `mlkem768x25519`, `mlkem768p384`, or `mlkem768p256`: hybrid post-quantum encryption keys, ML-KEM-768 paired with X25519, P-384, or P-256. `mlkem768p256` is the one [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey) can also use.
* `mlkem768`: a pure ML-KEM-768 encryption key. It has no `piv-slot`, needs the PIN but no touch, and you can have only one.

`piv-slot` is the slot for the classical key: `9a`, `9c`, `9d`, `9e`, or a retired slot `82` to `95` (quote them). Hybrids use it for their classical half. `pq-slot` (hardware mode only) puts the post-quantum half in a second slot; `mlkem768p256` doesn't take one and always keeps it in software. `skip-touch: true` generates a classical key that doesn't need a touch and silences its notifications; existing keys keep their touch policy. `requires` (`pre57`, `ed25519`, `x25519`, `fips`, or `native-pq`) limits an identity to matching YubiKeys, so one file can serve several models. With `requires`, the YubiKey must be plugged in when the agent starts.

Each identity gets its own socket: with `-l /opt/homebrew/var/run/yubikey-agent` and `name: main`, the socket is `/opt/homebrew/var/run/yubikey-agent-main`. `name: ""` uses the path itself, and omitting `name` uses the slot name (`Authentication`, `Signature`, ...). See [config_example.yaml](config_example.yaml).

Setup saves the layout on the YubiKey, so the agent works without the config file after that. To add identities, rerun `yubikey-agent -setup -config ...`: it shows what will change, reuses compatible keys, and keeps everything not in the config. If a key really has to be replaced, it says so and asks you to type a confirmation. Check your SSH authorized keys and anything encrypted to that key first.

Default setup and automatic placement leave the retired slots alone, since age-plugin-yubikey uses them. To share an identity with it, configure `mlkem768p256` in a free retired slot, run setup, and export it with `age-plugin-yubikey --identity --slot N` (the plugin numbers retired slots 1 to 20). Only provision with one tool at a time.

The old `keyslots` config format is no longer accepted. Translate entries to `ssh-classical` or `ecdh-classical`, keeping the slot and name.

### Conflicts with `gpg-agent` and Yubikey Manager

`yubikey-agent` takes a persistent transaction so the YubiKey will cache the PIN after first use. Unfortunately, this makes the YubiKey PIV and PGP applets unavailable to any other applications, like `gpg-agent` and Yubikey Manager. Our upstream [is investigating solutions to this annoyance](https://github.com/go-piv/piv-go/issues/47).

If you need `yubikey-agent` to release its lock on the YubiKey, send it a hangup signal or use `ssh-add`'s "delete all identities" flag. Likewise, you might have to kill `gpg-agent` after use for it to release its own lock.

```
ssh-add -D
```

This does not affect the FIDO2 functionality.

### ECDH

While the agent is active, `yubikey-agent` holds a persistent transaction, necessitating that it be temporarily disabled for other applications (ex. [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey)) to function as expected.

To alleviate the pain of swapping back and forth, `yubikey-agent` supports ECDH requests in additional to traditional SSH socket operations. For ECDH using NIST P-256, requests should be sent using SSH agent flag `0x40000000`, while X25519 requests should be sent using flag `0x20000000`, and P-384 requests using `0x01000000`.

Keys must be configured as `ecdh-classical` identities. X25519 keys must be generated as X25519 keys; Yubikey-hosted ED25519 keys cannot be used for ECDH.

ML-KEM identities answer decapsulation requests the same way, with flag `0x10000000` for `mlkem768`, `0x08000000` for `mlkem768x25519`, `0x04000000` for `mlkem768p256`, and `0x02000000` for `mlkem768p384`. Hybrids return both shared secrets; combining them is up to the client.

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

In practice, any PIV token with an RSA or ECDSA P-256 key and certificate in the Authentication slot should work, with any PIN and touch policy. Simply skip the setup step and use `ssh-add -L` to view the public key.

`yubikey-agent -setup` generates a random Management Key and [stores it in PIN-protected metadata](https://pkg.go.dev/github.com/go-piv/piv-go/piv?tab=doc#YubiKey.SetMetadata). The enrollment layout and encrypted post-quantum seeds are stored in PIV data objects; `yubikey-agent -storage` shows how much space they use (firmware below 6).

### Alternatives

#### Native FIDO2

Recent versions of OpenSSH [support using FIDO2 tokens directly](https://buttondown.email/cryptography-dispatches/archive/cryptography-dispatches-openssh-82-just-works/). Since those are their own key type, they require server-side support, which has only recently reached Debian and [GitHub](https://www.yubico.com/blog/github-now-supports-ssh-security-keys/).

FIDO2 SSH keys by default don't require a PIN, and require a private key file, acting more like a second factor. `yubikey-agent` keys always require PINs and can be ported to a different machine simply by plugging in the YubiKey. (With recent enough tokens such as a YubiKey 5, a similar setup can be achieved by using the `verify-required` and `resident` options, after setting a FIDO2 PIN with YubiKey Manager: the private key file will still be required, but it can be regenerated from the YubiKey.)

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
