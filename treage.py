"""Encrypt one file with age and Trezor."""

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


class TreageError(Exception):
    """A diagnostic safe to display to the user."""


def _io_reason(exc: OSError) -> str:
    if exc.errno is None:
        return "I/O error"
    return f"[Errno {exc.errno}] {os.strerror(exc.errno)}"


def _generate_identity() -> bytes:
    result = subprocess.run(
        ["age-keygen", "-pq"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    keys = [
        line
        for line in result.stdout.splitlines()
        if line and not line.startswith(b"#")
    ]
    # Restrict the input to a single native identity. age verifies the checksum.
    if len(keys) != 1 or not re.fullmatch(
        rb"AGE-SECRET-KEY-PQ-1[AC-HJ-NP-Z02-9]{58}", keys[0]
    ):
        raise TreageError(
            "Expected one hybrid identity from age-keygen. Check your age installation."
        )
    return keys[0]


def _passphrase() -> str:
    first = getpass.getpass("Wallet passphrase (empty for standard wallet): ")
    if first != getpass.getpass("Confirm wallet passphrase: "):
        raise TreageError("Passphrases do not match. Try again.")
    return first


def _encrypt_private_key(identity: bytes, label: str) -> bytes:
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
            warnings.catch_warnings(action="error", category=getpass.GetPassWarning),
            client.get_default_client(
                "Treage",
                pin_callback=lambda _: getpass.getpass(
                    "PIN positions (789 / 456 / 123): "
                ),
                code_entry_callback=lambda: getpass.getpass("Trezor pairing code: "),
                button_callback=lambda _: print("Check your Trezor.", file=sys.stderr),
            ) as device,
            closing(get_session(device, passphrase_callback=_passphrase)) as session,
        ):
            return misc.encrypt_keyvalue(
                session,
                tools.parse_path(DERIVATION_PATH),
                label,
                identity + b"\x03" * 3,
                ask_on_encrypt=False,
                ask_on_decrypt=True,
            )
    except (getpass.GetPassWarning, EOFError) as exc:
        raise TreageError(
            "Cannot read hidden input. Run Treage in a secure terminal."
        ) from exc
    except exceptions.Cancelled as exc:
        raise TreageError("Trezor operation cancelled.") from exc
    except OSError as exc:
        raise TreageError(
            f"Trezor failed. {_io_reason(exc)}. Check the connection."
        ) from exc
    except (exceptions.TrezorException, RuntimeError, ValueError) as exc:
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
    with NamedTemporaryFile(dir=directory, delete=False) as output:
        try:
            yield output.file
        finally:
            path = Path(output.name)
            if _matches(path, output.file):
                path.unlink()


def _encrypt(source: Path) -> None:
    if not source.is_file():
        raise TreageError("Select an existing regular file.")
    ciphertext = source.with_name(source.name + ".age")
    metadata = source.with_name(source.name + ".treage")
    for path in (ciphertext, metadata):
        if os.path.lexists(path):
            raise TreageError(
                f"Destination {str(path)!r} already exists. Move it first."
            )
    label = f"Treage: {source.name}"
    identity = _generate_identity()
    with (
        _temporary_output(ciphertext.parent) as data,
        _temporary_output(metadata.parent) as info,
    ):
        subprocess.run(
            ["age", "-e", "-i", "-", str(source.absolute())],
            input=identity + b"\n",
            stdout=data,
            stderr=subprocess.DEVNULL,
            check=True,
        )
        encrypted = _encrypt_private_key(identity, label)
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
        outputs = ((data, ciphertext), (info, metadata))
        for temporary, _ in outputs:
            temporary.flush()
            os.fsync(temporary.fileno())
            if not _matches(Path(temporary.name), temporary):
                raise TreageError(
                    "Temporary file changed. Retry in a trusted directory."
                )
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


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return its exit status. argparse exits for help and usage."""
    parser = argparse.ArgumentParser(
        prog="treage", description=__doc__, allow_abbrev=False
    )
    parser.add_argument("--version", action="version", version="%(prog)s 0.1.0")
    parser.add_argument(
        "-e", "--encrypt", action="store_true", help="encrypt (default)"
    )
    parser.add_argument("file", type=Path)
    args = parser.parse_args(argv)
    try:
        _encrypt(args.file)
    except subprocess.CalledProcessError as exc:
        print(
            f"treage: {exc.cmd[0]} failed with status {exc.returncode}. "
            "Check age 1.3.0+ and file permissions.",
            file=sys.stderr,
        )
        return 1
    except OSError as exc:
        if exc.filename in ("age-keygen", "age"):
            advice = f"Check {exc.filename} on PATH. Install age 1.3.0 or later."
        elif isinstance(exc, FileExistsError):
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
