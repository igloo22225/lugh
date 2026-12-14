# Manual Linux setup with systemd

Follow these steps if your installation does not already configure a systemd user service.

If you [installed with Nix](README.md#nix), use the packaged binary and skip this copy step.
Otherwise follow the README's [build instructions](README.md#building-from-source), then place the binary in `$PATH`.

```text
$ sudo cp lugh /usr/local/bin/
```

Make sure you have a `pinentry` program that works for you (terminal-based or graphical) in `$PATH`.

Touch alerts use a desktop notification service on the user D-Bus session bus. Without one the agent still works, but no alert is shown.

Make sure the PC/SC daemon is running before using the agent.
On NixOS set `services.pcscd.enable = true;`; on other systemd distributions with a PC/SC socket unit, run:

```text
$ sudo systemctl enable --now pcscd.socket
```

Use `lugh -setup` to create a new key on the YubiKey.

```text
$ lugh -setup
```

Then, create a systemd user service at `~/.config/systemd/user/lugh.service`
with the contents of [lugh.service](contrib/systemd/user/lugh.service).
With Nix, use `lib/systemd/user/lugh.service` from the built package instead; it points at the Nix store binary.
On NixOS, you can add the package to `systemd.packages` instead of copying the user unit.

Depending on your distribution (`systemd <=239` or no user namespace support),
you might need to edit the `ExecStart=` line and some of the sandboxing
options.

Refresh systemd and start lugh.

```text
$ systemctl --user daemon-reload
$ systemctl --user enable --now lugh
```

Finally, add the following line to your shell profile and restart it.

```
export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR}/lugh/lugh.sock"
```

### Keeping keys out of swap

The unit sets `MemorySwapMax=0` to prevent the agent's memory from being
swapped out. This requires cgroup v2 with the memory controller delegated to
user services, as on current systemd installations. Without those prerequisites,
the setting may have no effect.

If swap is active and the agent is not protected by a zero cgroup swap limit,
it logs a warning at startup in agent mode, including when run outside the
unit. This check reflects the state at startup; it does not monitor later changes.

This setting does not protect a hibernation image. Use encrypted swap or
disable hibernation.

### WSL only: allow PowerShell interop

If PIN or touch prompts work when the agent runs interactively but fail under the user service, the unit's socket restrictions are stopping it from launching Windows PowerShell. Run `systemctl --user edit lugh.service`, add the lines below, and restart the service. Leave the restriction in place on native Linux.

```ini
[Service]
RestrictAddressFamilies=
```
