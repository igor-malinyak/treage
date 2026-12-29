# Treage

A CLI for using [age](https://github.com/FiloSottile/age) with
[Trezor](https://trezor.io/) via [SLIP-0011](https://github.com/satoshilabs/slips/blob/master/slip-0011.md).

## Install

Treage requires Python 3.11 or later. Choose one installation method.
All installation methods include USB and Bluetooth support.

### pip

Create and activate a virtual environment following the
[Python Packaging User Guide][venv], then install Treage.

```sh
python3 -m pip install treage
```

### pipx

```sh
pipx install treage
```

### uv

```sh
uv tool install treage
```

### Install from source

Create and activate a virtual environment following the
[Python Packaging User Guide][venv], then run this from the repository root.

```sh
python3 -m pip install .
```

[venv]: https://packaging.python.org/en/latest/guides/installing-using-pip-and-virtual-environments/

### Configure age

For all installation methods, install [age and age-keygen](https://github.com/FiloSottile/age#installation)
1.3.0 or later separately. Set `TREAGE_AGE_DIR` to the absolute path of the
directory containing both executables. Make sure you trust both programs.
Encryption and decryption require this environment variable.

## Connect a Trezor

Use a trusted computer, a private working directory and a secure terminal.
Treage detects the device automatically. Choose either connection.

- **USB** — Direct USB access requires libusb 1.0 and permission
  to access the device.
  - **macOS** — Install libusb, for example by running `brew install libusb`
    with Homebrew.
  - **Linux** — Install libusb if missing and check the
    [Trezor udev rules](https://trezor.io/guides/trezorctl/udev-rules).
  - **Windows** — A compatible USB driver may be required.
- **Bluetooth** — Enable Bluetooth on the computer and the Trezor.
  For the first connection, put your Trezor into Bluetooth pairing mode.
  Allow Bluetooth access if prompted and check that the pairing codes
  match on both devices before accepting.

## Pair a Trezor

If your device supports the [Trezor–Host Protocol (THP)](https://docs.trezor.io/trezor-firmware/common/thp/specification.html),
run `-p` (`--pair`) once on each host before encrypting or decrypting.
Devices without THP can skip this step.

```sh
treage -p
```

Check the application name `Treage` on the Trezor and enter the six-digit
code from its screen in the terminal when prompted. This step is separate
from Bluetooth pairing in the operating system. It works without Trezor
Suite, trezorctl or the age tools.

Treage stores pairing credentials through Python's
[keyring](https://keyring.readthedocs.io/). Their protection depends on
the configured backend. Treage never saves your PIN, passphrase, pairing
code or unencrypted age identity.

The pairing code is only needed when pairing. The Trezor can still ask
you to approve a connection, unlock with your PIN, select a wallet, enter
a passphrase or approve private key release. Treage never requests THP
autoconnect.

Run `-p` again if the pairing is missing or the device rejects it.
The `-f` (`--forget`) command forgets all Treage pairings on this host,
but a backend error can leave individual entries in `keyring`.

```sh
treage -f
```

## Encrypt and back up

```sh
treage backup.zip
```

Encryption is the default (`-e`, `--encrypt`). Treage keeps the source
and generates a fresh hybrid age identity (ML-KEM-768 + X25519) for each
encryption. The Trezor encrypts its private key. There is no separate
confirmation for this step. Unlocking and wallet prompts are separate.

**Keep both `backup.zip.age` and `backup.zip.treage`.** The second file
holds the encrypted private key, label, derivation path, confirmation
policy and recovery instructions. The label reveals the original name
even if you rename both files. Recovery requires the same wallet and
passphrase, if enabled. Verify a restore before relying on the backup.

## Decrypt

On a new host, pair the Trezor there first if it supports THP. Use the
same wallet and passphrase as before. The original host's pairing is
never part of the backup and is unnecessary for recovery.

Place the pair in a trusted directory where `backup.zip` does not exist and run

```sh
treage -d backup.zip.age
```

Check the original label on the Trezor before approving private key release.
For this example, expect `Treage: private key for backup.zip`.
Renaming either file leaves the label unchanged.
If the label is unexpected or you cannot verify it on the display, cancel.

For custom paths, use `-o` (`--output`) and `-m` (`--metadata`) in either mode.
For example, after moving and renaming the pair, run

```sh
treage -d archive.bin -m keys/archive.treage -o restored.zip
```

Treage refuses paths already occupied by files or links at startup.
Without `-m`, it replaces the final `.age` on the ciphertext path with
`.treage`, or appends `.treage` if absent.
Without `.age`, decryption needs `-o`.

## Recover without Treage

The optional `recovery` field in the `.treage` file describes how to recover
the matching `.age` file with `trezorctl` and the age tools above.
Treage ignores this field when decrypting.

Use the same Trezor wallet and passphrase, if enabled. Pass the exact
values from the JSON to `trezorctl crypto decrypt-keyvalue` as separate
arguments. Use `--` before `KEY` to end option parsing. The path, label
and confirmation policy all affect which key the Trezor uses. Check
the original label on the device before approving.

| Metadata field | trezorctl argument |
| --- | --- |
| `derivationPath` | `--address` |
| `prompt` | `--prompt` (only `decrypt` or `always`) |
| `label` | `KEY` (first positional argument) |
| `encryptedPrivateKey` | `VALUE` (second positional argument, in hex) |

**The command writes the private key to stdout.** Pipe it directly to
a trusted process. Never display the key, save it to a file or pass it
as an argument.

1. Remove the final LF or CRLF from the binary output. Expect 80 bytes.
   Verify and remove the three PKCS#7 padding bytes (`03 03 03` in hex).
2. Require one 77-byte ASCII identity starting with `AGE-SECRET-KEY-PQ-1`.
   Pipe it as a single line to `age-keygen -y` and stop if validation fails.
3. Pipe the same private identity to `age -d -i - backup.zip.age`, using
   your encrypted file's name.

## Trust and compatibility

Device approval covers the supplied label and operation. The Trezor cannot
verify which file the host uses. The host handles plaintext and the private
identity in memory and can capture both if compromised. The metadata is
unauthenticated. PKCS#7 only supplies padding.

Use a trusted directory and choose different output paths. Treage checks
them before starting. Avoid changing the files or output paths until the
operation finishes. An interrupted encryption may leave only one of the
two files.

See the [threat model](https://github.com/igor-malinyak/treage/blob/main/docs/security/threat-model.md)
for the review scope and assumptions.

Treage 0.1.0 ([`26d2dfc`](https://github.com/igor-malinyak/treage/commit/26d2dfce3240645b792ccbce38ebf4854c3f747c))
was tested with a Trezor Safe 7 over USB and Bluetooth on macOS
27.2.1 (arm64) with Python 3.13.18, trezor 0.20.2 and age and age-keygen 1.4.0.
USB pairing and recovery also passed in an Ubuntu 24.04 arm64 VM on
the same Mac. See the [manual test results](https://github.com/igor-malinyak/treage/issues/1#issuecomment-8169928681).

## License

[The Unlicense](https://github.com/igor-malinyak/treage/blob/main/LICENSE)
