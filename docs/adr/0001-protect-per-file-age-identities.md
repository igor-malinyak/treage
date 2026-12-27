# Protect a fresh age identity for each encryption

Treage uses `age-keygen` to generate a fresh hybrid identity for each encryption
and stores its Trezor-encrypted form in the companion `.treage` file.
This keeps key generation in age and avoids deriving an identity from a
deterministic SLIP-0011 response or implementing Bech32 conversion in Treage.

The `trezorctl crypto encrypt-keyvalue` command takes its input as a
command-line argument, which would expose the private identity.
Treage passes the identity in memory through the official `trezorlib` API.
The Python environment running Treage therefore needs the `trezor` package.

See [ADR 0002](0002-recover-the-encrypted-private-key.md) for the recovery format.
The security review remains open.
