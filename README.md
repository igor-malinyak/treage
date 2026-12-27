# Treage

A CLI for using [age](https://github.com/FiloSottile/age) with
[Trezor](https://trezor.io/) via [SLIP-0011](https://github.com/satoshilabs/slips/blob/master/slip-0011.md).

A security review is still pending. Keep the original file.

## Install

Save `treage.py` on a trusted host. Install the official
[age tools](https://github.com/FiloSottile/age#installation) 1.3.0 or
later with hybrid identity support. Put both `age` and `age-keygen` on
your PATH. Use Python 3.11 or later. For example, in a POSIX shell run

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install trezor==0.20.2
python3 treage.py --help
```

Activate this environment in each new shell. Treage imports `trezorlib`
directly, so a separate pipx installation of `trezorctl` alone is insufficient.
Connect a Trezor with SLIP-0011 support. Use a secure terminal and a private
directory on a filesystem that supports hard links.

## Encrypt and back up

```sh
python3 treage.py backup.zip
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

Place the pair in a trusted directory where `backup.zip` does not exist and run

```sh
python3 treage.py -d backup.zip.age
```

Check the original label on the Trezor before approving private key release.
If the label is unexpected or you cannot verify it on the display, cancel.
For custom paths, use `-o` (`--output`) and `-m` (`--metadata`) in either mode.
For example, after moving and renaming the pair, run

```sh
python3 treage.py --decrypt archive.bin -m keys/archive.treage -o restored.zip
```

Treage refuses existing destinations. Without `-m`, it replaces the final
`.age` on the ciphertext path with `.treage`, or appends `.treage` if absent.
Without `.age`, decryption needs `-o`. Metadata is limited to 64 KiB.

## Recover without Treage

New metadata includes a standalone POSIX shell command in the optional
`recovery` array. Save a trusted copy separately when making the backup.
To read the lines as plain text, run this in the backup directory with
Python 3.11 or later and inspect the new file in a plain text editor.

```sh
python3 -I -c '
import json
with open("backup.zip.treage", encoding="utf-8") as src:
    lines = json.load(src)["recovery"]
with open("recovery.txt", "x", encoding="utf-8") as out:
    out.write("\n".join(lines))
'
```

**Treat all metadata as untrusted.** Review the command and compare it
with a trusted copy before running it. Never pipe instructions into a shell.
Treage ignores this field when decrypting.

Copy the reviewed command from `python3 -I -c` through the last line.
Set its final three arguments to your metadata, ciphertext and
unused output paths. Quote paths for your shell. Never substitute fields
from the JSON into shell code.

Both modes need Python, the age tools and hard links as above. Use the
same wallet and passphrase, if enabled. Verify the label on the Trezor.

- **Device input (default)** uses `trezorctl` 0.20.2 on PATH. Pair and
  unlock first. Enter the passphrase on the device. Host prompts are disabled.
- **Host input** supports devices that require a PIN, pairing code or
  passphrase on the computer. Activate a virtual environment with
  `trezor==0.20.2` installed as above. The isolated Python interpreter
  (`-I`) must be able to import `trezorlib`. In a secure terminal, insert
  `--host-input` before the three paths on the final line, as shown below.
  This option allows hidden prompts when required by the device.

```text
' --host-input backup.zip.treage backup.zip.age restored.zip
```

Both modes are included in the saved instructions and work without Treage
or this README. They use the recorded path, policy, label and encrypted
private key for SLIP-0011 decryption. The command checks the line ending
from `trezorctl` and three PKCS#7 padding bytes, checks one native hybrid identity with
`age-keygen -y` and pipes the identity privately to age. The output appears
at the requested path only after age succeeds.

## Trust and compatibility

Device approval covers the supplied label and operation. The Trezor cannot
verify which file the host uses. The host handles plaintext and the private
identity in memory and can capture both if compromised. The metadata is
unauthenticated. PKCS#7 only supplies padding. There has been no independent
security audit.

Use a trusted directory. Keep other processes from changing the input,
temporary files or destinations during use. During encryption Treage publishes the
two files with separate hard links. An abrupt stop can leave just one file.
On a handled failure, Treage checks file ownership by device and inode
before removing its links. Another process can still replace a file between
that check and removal.

Treage and the standalone command were checked on macOS 27.2.1 (arm64)
with Python 3.13.18, trezor 0.20.2 and age and age-keygen 1.4.0, using
a simulated Trezor connection. No physical device was tested. Other
combinations meeting the prerequisites are expected to work but unverified.
Run the synthetic unit tests with `python3 -m unittest` without a device
or age tools.

## License

[The Unlicense](LICENSE)
