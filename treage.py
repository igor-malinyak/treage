"""Encrypt or decrypt one file with age and Trezor."""

import argparse
import getpass
import json
import logging
import os
import re
import subprocess
import sys
import warnings
from collections.abc import Generator
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import IO

DERIVATION_PATH = "m/10011'/0'"
MAX_METADATA_BYTES = 64 * 1024
HYBRID_IDENTITY = re.compile(rb"AGE-SECRET-KEY-PQ-1[AC-HJ-NP-Z02-9]{58}")
# A 77-byte identity always needs three bytes of PKCS#7 padding.
PADDING = b"\x03" * 3


class TreageError(Exception):
    """A diagnostic safe to display to the user."""


def _io_reason(exc: OSError) -> str:
    if exc.errno is None:
        return "I/O error"
    return f"[Errno {exc.errno}] {os.strerror(exc.errno)}"


def _run_age(
    command: list[str], *, stdout: IO[bytes] | int, identity: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            command,
            input=identity + b"\n" if identity is not None else None,
            stdout=stdout,
            stderr=subprocess.DEVNULL,
            check=True,
        )
    except OSError as exc:
        raise TreageError(
            f"{_io_reason(exc)}. Check {command[0]} on PATH. Install age 1.3.0 or later."
        ) from exc


def _generate_identity() -> bytes:
    result = _run_age(["age-keygen", "-pq"], stdout=subprocess.PIPE)
    keys = [
        line
        for line in result.stdout.splitlines()
        if line and not line.startswith(b"#")
    ]
    # Restrict the input to a single native identity. age verifies the checksum.
    if len(keys) != 1 or not HYBRID_IDENTITY.fullmatch(keys[0]):
        raise TreageError(
            "Expected one hybrid identity from age-keygen. Check your age installation."
        )
    return keys[0]


def _hidden_input(prompt: str) -> str:
    try:
        with warnings.catch_warnings(action="error", category=getpass.GetPassWarning):
            return getpass.getpass(prompt)
    except (getpass.GetPassWarning, EOFError) as exc:
        raise TreageError(
            "Cannot read hidden input. Run Treage in a secure terminal."
        ) from exc


def _passphrase() -> str:
    first = _hidden_input("Wallet passphrase (empty for standard wallet): ")
    if first != _hidden_input("Confirm wallet passphrase: "):
        raise TreageError("Passphrases do not match. Try again.")
    return first


def _slip11(
    value: bytes, path: str, label: str, *, decrypt: bool, ask_on_encrypt: bool = False
) -> bytes:
    try:
        from trezorlib import client, exceptions, misc, tools

        get_session = client.get_default_session
    except (ImportError, AttributeError) as exc:
        raise TreageError("Install trezor 0.20.2 in this Python environment.") from exc

    # trezorlib's packet logging can include the padded private key.
    previous_level = logging.root.manager.disable
    try:
        logging.disable(logging.CRITICAL)
        with (
            client.get_default_client(
                "Treage",
                pin_callback=lambda _: _hidden_input(
                    "PIN positions (789 / 456 / 123): "
                ),
                code_entry_callback=lambda: _hidden_input("Trezor pairing code: "),
                button_callback=lambda _: print("Check your Trezor.", file=sys.stderr),
            ) as device,
            closing(get_session(device, passphrase_callback=_passphrase)) as session,
        ):
            operation = misc.decrypt_keyvalue if decrypt else misc.encrypt_keyvalue
            return operation(
                session,
                tools.parse_path(path),
                label,
                value,
                ask_on_encrypt=ask_on_encrypt,
                ask_on_decrypt=True,
            )
    except exceptions.Cancelled as exc:
        raise TreageError("Trezor operation cancelled.") from exc
    except OSError as exc:
        raise TreageError(
            f"Trezor failed. {_io_reason(exc)}. Check the connection."
        ) from exc
    # Only WebUSB loads usb1. Its open call can raise USBError directly.
    except getattr(sys.modules.get("usb1"), "USBError", ()) as exc:
        raise TreageError("Trezor failed. Check the USB connection.") from exc
    except (exceptions.TrezorException, RuntimeError, ValueError, EOFError) as exc:
        raise TreageError(
            "Trezor failed. Check the connection, PIN and wallet settings."
        ) from exc
    finally:
        logging.disable(previous_level)


def _matches(path: Path, opened: IO[bytes]) -> bool:
    try:
        return os.path.samestat(path.lstat(), os.fstat(opened.fileno()))
    except FileNotFoundError:
        return False


@contextmanager
def _temporary_output(directory: Path) -> Generator[IO[bytes], None, None]:
    # tempfile normalizes ".." before following symlinks.
    try:
        directory = directory.resolve(strict=True)
    except RuntimeError as exc:
        raise TreageError(
            "Check the destination directory for a symlink loop."
        ) from exc
    with NamedTemporaryFile(dir=directory, delete=False) as output:
        try:
            yield output.file
        finally:
            path = Path(output.name)
            if _matches(path, output.file):
                path.unlink()


def _publish(*outputs: tuple[IO[bytes], Path]) -> None:
    for temporary, _ in outputs:
        temporary.flush()
        os.fsync(temporary.fileno())
        if not _matches(Path(temporary.name), temporary):
            raise TreageError("Temporary file changed. Retry in a trusted directory.")
    try:
        for temporary, destination in outputs:
            os.link(temporary.name, destination)
        if not all(_matches(path, file) for file, path in outputs):
            raise TreageError("Destination changed. Retry in a trusted directory.")
    except (OSError, KeyboardInterrupt, TreageError):
        # An interrupt can occur just after link succeeds. Check ownership by inode.
        for temporary, destination in outputs:
            if _matches(destination, temporary):
                destination.unlink()
        raise


def _valid_derivation_path(path: str) -> bool:
    if path == "m":
        return True
    parts = path.removeprefix("m/").split("/")
    if len(parts) > 255:
        return False
    for part in parts:
        if not re.fullmatch(r"-[0-9]{1,10}|[0-9]{1,10}['h]?", part):
            return False
        if int(part.lstrip("-").rstrip("'h")) >= 2**31:
            return False
    return True


def _check_destinations(*paths: Path) -> None:
    for path in paths:
        if os.path.lexists(path):
            raise TreageError(
                f"Destination {str(path)!r} already exists. Move it first."
            )


def _metadata_path(ciphertext: Path) -> Path:
    return ciphertext.with_name(ciphertext.name.removesuffix(".age") + ".treage")


def _decrypt(source: Path, plaintext: Path | None, metadata: Path | None) -> None:
    if plaintext is None:
        name = source.name.removesuffix(".age")
        if name == source.name or name in ("", ".", ".."):
            raise TreageError("Use --output when the input has no usable <name>.age.")
        plaintext = source.with_name(name)
    metadata = metadata or _metadata_path(source)
    _check_destinations(plaintext)
    if not metadata.is_file():
        raise TreageError(f"Select a regular metadata file at {str(metadata)!r}.")
    if source.samefile(metadata):
        raise TreageError("Choose different paths for ciphertext and metadata.")
    with metadata.open("rb") as stream:
        raw = stream.read(MAX_METADATA_BYTES + 1)
    if len(raw) > MAX_METADATA_BYTES:
        raise TreageError("Oversized metadata. Select a .treage file up to 64 KiB.")
    try:
        document = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise TreageError("Invalid metadata. Check the UTF-8 JSON file.") from exc
    if (
        not isinstance(document, dict)
        or type(document.get("version")) is not int
        or document["version"] != 1
        or document.get("prompt") not in ("decrypt", "always")
        or not isinstance(document.get("label"), str)
        or not document["label"]
        or "\x00" in document["label"]
        or re.search(r"[\ud800-\udfff]", document["label"])
        or not isinstance(document.get("derivationPath"), str)
        or not _valid_derivation_path(document["derivationPath"])
        or not isinstance(document.get("encryptedPrivateKey"), str)
        or not re.fullmatch(r"[0-9a-fA-F]{160}", document["encryptedPrivateKey"])
    ):
        raise TreageError("Invalid metadata. Select a valid v1 .treage file.")
    padded = _slip11(
        bytes.fromhex(document["encryptedPrivateKey"]),
        document["derivationPath"],
        document["label"],
        decrypt=True,
        ask_on_encrypt=document["prompt"] == "always",
    )
    if (
        not isinstance(padded, bytes)
        or not padded.endswith(PADDING)
        or not HYBRID_IDENTITY.fullmatch(identity := padded.removesuffix(PADDING))
    ):
        raise TreageError("Invalid recovered identity. Check the wallet and metadata.")
    try:
        _run_age(["age-keygen", "-y"], identity=identity, stdout=subprocess.DEVNULL)
    except subprocess.CalledProcessError as exc:
        raise TreageError(
            "age-keygen rejected the identity. Check the wallet, metadata and age version."
        ) from exc
    with _temporary_output(plaintext.parent) as data:
        _run_age(
            ["age", "-d", "-i", "-", str(source.absolute())],
            identity=identity,
            stdout=data,
        )
        _publish((data, plaintext))


def _encrypt(source: Path, ciphertext: Path | None, metadata: Path | None) -> None:
    ciphertext = ciphertext or source.with_name(source.name + ".age")
    metadata = metadata or _metadata_path(ciphertext)
    _check_destinations(ciphertext, metadata)
    if ciphertext.name == metadata.name and ciphertext.parent.samefile(metadata.parent):
        raise TreageError("Choose different paths for ciphertext and metadata.")
    label = f"Treage: {source.name}"
    identity = _generate_identity()
    with (
        _temporary_output(ciphertext.parent) as data,
        _temporary_output(metadata.parent) as info,
    ):
        _run_age(
            ["age", "-e", "-i", "-", str(source.absolute())],
            identity=identity,
            stdout=data,
        )
        encrypted = _slip11(identity + PADDING, DERIVATION_PATH, label, decrypt=False)
        if len(encrypted) != 80 or identity in encrypted:
            raise TreageError(
                "Invalid encrypted private key. Check your Trezor and retry."
            )
        document = json.dumps(
            {
                "version": 1,
                "derivationPath": DERIVATION_PATH,
                "label": label,
                "encryptedPrivateKey": encrypted.hex(),
                "prompt": "decrypt",
            },
            ensure_ascii=False,
            indent=2,
        )
        info.write(document.encode("utf-8"))
        _publish((data, ciphertext), (info, metadata))


def _file_path(value: str) -> Path:
    if os.path.basename(value) in ("", ".", "..") or "\x00" in value:
        raise argparse.ArgumentTypeError("Provide a file path.")
    return Path(value)


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return its exit status. argparse exits for help and usage."""
    parser = argparse.ArgumentParser(
        prog="treage", description=__doc__, allow_abbrev=False
    )
    parser.add_argument("--version", action="version", version="%(prog)s 0.1.0")
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument(
        "-e", "--encrypt", action="store_true", help="encrypt (default)"
    )
    operation.add_argument("-d", "--decrypt", action="store_true", help="decrypt")
    parser.add_argument(
        "-o", "--output", type=_file_path, help="ciphertext or plaintext destination"
    )
    parser.add_argument(
        "-m",
        "--metadata",
        type=_file_path,
        help="metadata file to write on encryption or read on decryption",
    )
    parser.add_argument("file", type=_file_path)
    args = parser.parse_args(argv)
    try:
        if not args.file.is_file():
            raise TreageError("Select an existing regular file.")
        if args.decrypt:
            _decrypt(args.file, args.output, args.metadata)
        else:
            _encrypt(args.file, args.output, args.metadata)
    except subprocess.CalledProcessError as exc:
        advice = (
            "Check the wallet and file pair. The data may be damaged."
            if args.decrypt
            else "Check age 1.3.0+ and file permissions."
        )
        print(
            f"treage: {exc.cmd[0]} failed with status {exc.returncode}. {advice}",
            file=sys.stderr,
        )
        return 1
    except OSError as exc:
        if isinstance(exc, FileExistsError):
            advice = "Destination already exists. Move it first."
        else:
            advice = "Cannot read or write files. Check permissions, space and hard link support."
        print(f"treage: {_io_reason(exc)}. {advice}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("treage: Operation cancelled.", file=sys.stderr)
        return 130
    except TreageError as exc:
        print(f"treage: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
