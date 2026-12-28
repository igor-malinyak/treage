# Treage

Treage lets people encrypt and decrypt files with age and a connected Trezor.

## Language

**Label**:
The text shown on the Trezor when approving an operation. For new files, Treage uses the original file name in `Treage: private key for <filename>`, as in `Treage: private key for backup.zip`. Recovery uses the exact stored label, including older and custom labels.
_Avoid_: Password, private key

**Derivation path**:
The BIP-32 path that selects the node used by the Trezor for a SLIP-0011 operation.
_Avoid_: File path

**SLIP-0011 value**:
The data a Trezor encrypts or decrypts for a given label. In Treage the input is the padded age private key when encrypting and the encrypted private key when decrypting.

**Confirmation policy**:
The pair of SLIP-0011 settings that determine when the Trezor asks for approval. Both settings affect the internal encryption key, even when only one direction is used.
_Avoid_: Passphrase

**Recovery metadata**:
The encrypted private key, the parameters needed to recover the age identity with the same Trezor wallet, and optional recovery instructions. The label can reveal the original file name even after the encrypted file is renamed.

**Recovery instructions**:
A short human-readable description of how to use the recovery metadata without Treage.

**Metadata file**:
The companion `.treage` file containing the recovery metadata for one encrypted `.age` file. By default, both files share the same base name and directory.
_Avoid_: Key file

**age identity**:
A private key that lets age recover a file key for the corresponding recipient. Treage uses hybrid post-quantum identities (ML-KEM-768 + X25519).

**Per-file identity**:
A fresh age identity generated for each encryption, even when encrypting the same file again.

**Encrypted private key**:
The encrypted form of the per-file identity stored in the metadata file. The Trezor decrypts it to recover the identity needed by age.
_Avoid_: Wrapped identity, file key

**Device confirmation**:
The user's physical approval of a SLIP-0011 operation on the Trezor. Treage requests this approval when recovering the private key, and the device displays the label supplied by the host.

**File key**:
The random secret age generates for each encryption, even when the recipient stays the same.

**Host**:
The computer running Treage. It handles plaintext and age secret key material during a file operation.
