# Treage

A CLI for using [age](https://github.com/FiloSottile/age) with
[Trezor](https://trezor.io/) via [SLIP-0011](https://github.com/satoshilabs/slips/blob/master/slip-0011.md).

A security review is still pending. Keep the original file.

Use Python 3.11 or later with the `trezor` package (0.20.2) and put
`age` and `age-keygen` (1.3.0 or later) on your PATH. Connect your Trezor
and use a directory on a filesystem that supports hard links.

```sh
python3 treage.py backup.zip
```

Keep both `backup.zip.age` and `backup.zip.treage`. The metadata file
contains the original name and the encrypted private key. Recovery requires
the same wallet and passphrase, if enabled. To recover the file, place
the pair in a trusted directory where `backup.zip` does not exist and run

```sh
python3 treage.py -d backup.zip.age
```

Check the original label on the Trezor before approving recovery.
Treage accepts metadata files up to 64 KiB.

Use a trusted directory. Keep other processes from changing the input,
temporary files or destinations during use. During encryption Treage publishes the
two files with separate hard links. An abrupt stop can leave just one file.
On a handled failure, Treage checks file ownership by device and inode
before removing its links. Another process can still replace a file between
that check and removal.

## License

[The Unlicense](LICENSE)
