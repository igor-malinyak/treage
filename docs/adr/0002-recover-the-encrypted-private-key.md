# Recover the encrypted age private key without Treage

Treage v1 stores the encrypted private key in `encryptedPrivateKey` as
lowercase hex. A fresh key from `age-keygen` already distinguishes each
encryption, so recovery needs no separate file ID.

## Encoding

Use the single ASCII hybrid age identity line without comments or a line
ending. Apply PKCS#7 padding with a 16-byte block size before SLIP-0011
encryption. The 77-byte identity becomes 80 bytes and the encrypted value
occupies 160 hex characters. Standard padding avoids a custom prefix and
does not authenticate the metadata.

## Confirmation

Treage writes `prompt` as `decrypt` for new files, following the
[entry-level policy in SLIP-0016](https://github.com/satoshilabs/slips/blob/master/slip-0016.md#entry-level-encryption).
Protecting a new key requires the device. Only releasing the private key
requires a separate SLIP-0011 confirmation.

When reading metadata, accept `decrypt` and `always`. Both require device
confirmation for decryption. Reject `encrypt`, `never` and unknown or missing
values before contacting the device. Use the recorded policy exactly
because both confirmation flags affect the key.

## Recovery instructions

The optional `recovery` field contains short English instructions for
manual recovery with `trezorctl`, `age-keygen` and `age`. Map the stored
fields to the exact `trezorctl` arguments. Keep the field text-only.
Embedding a script would duplicate the decryption logic in every backup
and require users to review executable code from untrusted metadata.
Treage ignores this field when decrypting.

The recovery pipeline must validate and remove PKCS#7 padding and pass a
single valid hybrid identity to age through a pipe without displaying the
private key.
