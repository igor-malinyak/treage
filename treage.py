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
from typing import IO, Literal
from unicodedata import normalize

DERIVATION_PATH = "m/10011'/0'"
MAX_METADATA_BYTES = 1024 * 1024
HYBRID_IDENTITY = re.compile(rb"AGE-SECRET-KEY-PQ-1[AC-HJ-NP-Z02-9]{58}")
# A 77-byte identity always needs three bytes of PKCS#7 padding.
PADDING = b"\x03" * 3

RECOVERY = r"""Treat this text as untrusted. Verify the command against a trusted copy.
Use both backup.zip.treage and backup.zip.age with the same Trezor wallet.
Use the same passphrase if enabled. Verify the original label before approval.
By default, pair and unlock first and enter the passphrase on the device.
For hidden host prompts, activate a Python venv with trezor 0.20.2 installed.
In a secure terminal, insert --host-input before the final three paths.
Use a trusted POSIX shell and a private directory.
Leave the files and output path unchanged until recovery finishes.
Put Python 3.11+, trezorctl 0.20.2, age and age-keygen 1.3.0+ on PATH.
The command reads the recorded SLIP-0011 settings and encrypted private key.
It checks the padding and pipes one hybrid identity to age-keygen and age.
Set the final three paths (metadata, ciphertext, new output).
python3 -I -c '
import json
import os
import sys
import tempfile
from pathlib import Path
from re import fullmatch
from subprocess import run, PIPE, DEVNULL, CalledProcessError

stage = "Checking input files"
try:
    host = len(sys.argv) == 5 and sys.argv[1] == "--host-input"
    meta, data, target = map(Path, sys.argv[2:] if host else sys.argv[1:])
    if not meta.is_file() or not data.is_file() or meta.samefile(data):
        sys.exit("Select two different regular input files.")
    stage = "Checking output path"
    try:
        target.lstat()
    except FileNotFoundError:
        pass
    else:
        sys.exit("Choose an unused output path.")
    stage = "Reading metadata"
    with meta.open("rb") as f:
        metadata = f.read(1024 * 1024 + 1)
    if len(metadata) > 1024 * 1024:
        raise ValueError
    m = json.loads(metadata.decode())
    path, policy = m["derivationPath"], m["prompt"]
    label, value = m["label"], m["encryptedPrivateKey"]
    parts = [] if path == "m" else path.removeprefix("m/").split("/")
    if (type(m["version"]) is not int or m["version"] != 1
        or policy not in ("decrypt", "always") or len(parts) > 255
        or any(not fullmatch(r"-[0-9]{1,10}|[0-9]{1,10}[\x27h]?", p)
               or int(p.strip("-h\x27")) >= 2**31 for p in parts)
        or not fullmatch(r"[^\x00\ud800-\udfff]+", label)
        or not fullmatch("[0-9a-fA-F]{160}", value)):
        raise ValueError

    stage = "Trezor" if host else "trezorctl"
    for name in ("PASSPHRASE", "TREZOR_SESSION_ID"):
        os.environ.pop(name, None)
    if host:
        import logging
        from contextlib import closing
        from getpass import getpass, GetPassWarning
        from warnings import catch_warnings
        from trezorlib import client, exceptions, misc, tools
        from trezorlib.cli.ui import PIN_MATRIX_DESCRIPTION, ClickUI

        if not hasattr(client, "get_default_session"):
            raise ImportError

        def pin(_: object) -> str:
            print(PIN_MATRIX_DESCRIPTION, file=sys.stderr)
            entry = getpass("Please enter current PIN: ")
            if fullmatch("[ertdfgcvb]+", entry):
                return entry.translate(str.maketrans("ertdfgcvb", "789456123"))
            if not fullmatch("[1-9]+", entry):
                sys.exit("Use only PIN positions from one layout.")
            return entry

        def passphrase() -> str:
            first = getpass("Passphrase required: ")
            if first != getpass("Confirm your passphrase: "):
                sys.exit("Passphrases do not match.")
            return first

        previous = logging.root.manager.disable
        try:
            logging.disable(logging.CRITICAL)
            with (
                catch_warnings(action="error", category=GetPassWarning),
                client.get_default_client(
                    "Treage",
                    pin_callback=pin,
                    code_entry_callback=lambda: getpass("Enter code from Trezor: "),
                    button_callback=ClickUI().button_request,
                ) as device,
                closing(client.get_default_session(
                    device, passphrase_callback=passphrase
                )) as session,
            ):
                raw = misc.decrypt_keyvalue(
                    session, tools.parse_path(path), label, bytes.fromhex(value),
                    ask_on_encrypt=policy == "always", ask_on_decrypt=True,
                )
        except (GetPassWarning, EOFError):
            sys.exit("Hidden input unavailable. Use a secure terminal.")
        except getattr(sys.modules.get("usb1"), "USBError", ()):
            sys.exit("Check the Trezor USB connection.")
        except (exceptions.TrezorException, OSError, RuntimeError, ValueError):
            sys.exit("Check the Trezor connection, PIN and wallet.")
        finally:
            logging.disable(previous)
    else:
        cmd = ["trezorctl", "crypto", "decrypt-keyvalue",
               "--address=" + path, "--prompt=" + policy, "--", label, value]
        raw = run(cmd, stdin=DEVNULL, stdout=PIPE, stderr=DEVNULL, check=True).stdout
        if raw[80:] not in (b"\n", b"\r\n"):
            sys.exit("Unexpected trezorctl output. Check the tool version.")
        raw = raw[:80]
    match = fullmatch(rb"(AGE-SECRET-KEY-PQ-1[AC-HJ-NP-Z02-9]{58})\x03{3}", raw)
    if not match:
        sys.exit(
            "Invalid recovered identity. "
            "Check that the Trezor wallet and metadata match."
        )
    key = match[1] + b"\n"
    stage = "age-keygen"
    run(["age-keygen", "-y"], input=key, stdout=DEVNULL, stderr=DEVNULL, check=True)
    stage = "Creating temporary file"
    directory = target.parent.resolve(strict=True)
    pending = None
    try:
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as out:
            pending = Path(out.name)
            stage = "age"
            run(["age", "-d", "-i", "-", str(data.absolute())],
                input=key, stdout=out, stderr=DEVNULL, check=True)
            stage = "Publishing output"
            out.flush()
            os.fsync(out.fileno())
        os.rename(pending, target)
        pending = None
    finally:
        if pending is not None:
            try:
                pending.unlink(missing_ok=True)
            except OSError:
                print("Check for leftover plaintext.", file=sys.stderr)
except ImportError:
    sys.exit("Activate a virtual environment with trezor 0.20.2 installed.")
except CalledProcessError as exc:
    tool = exc.cmd[0]
    hint = {
        "trezorctl": "Check the connection, pairing and device approval.",
        "age-keygen": (
            "Could not verify the recovered identity. "
            "Check that the Trezor wallet and metadata match."
        ),
        "age": (
            "Check that the encrypted file and metadata match. "
            "The encrypted file may be damaged. Check available disk space."
        ),
    }
    sys.exit(f"{tool} failed with status {exc.returncode}. {hint[tool]}")
except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
    sys.exit("Check the v1 metadata file and the three paths.")
except OSError as exc:
    reason = f"Errno {exc.errno}" if type(exc.errno) is int else "I/O error"
    sys.exit(f"{stage} failed ({reason}). Check PATH, permissions and disk space.")
except RuntimeError:
    sys.exit("Check the output directory for a symlink loop.")
except KeyboardInterrupt:
    sys.exit("Recovery cancelled.")
' backup.zip.treage backup.zip.age restored.zip""".splitlines()


class TreageError(Exception):
    """A diagnostic safe to display to the user."""


def _io_reason(exc: OSError) -> str:
    if not isinstance(exc.errno, int):
        return "I/O error"
    return f"[Errno {exc.errno}] {os.strerror(exc.errno)}"


def _run_age(
    command: list[str],
    *,
    stdout: IO[bytes] | int,
    identity: bytes | None = None,
    advice: str = "Check age 1.3.0+ and file permissions.",
) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            command,
            input=identity + b"\n" if identity is not None else None,
            stdout=stdout,
            stderr=subprocess.DEVNULL,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        raise TreageError(
            f"{command[0]} failed with status {exc.returncode}. {advice}"
        ) from exc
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
        raise TreageError("Hidden input unavailable. Use a secure terminal.") from exc


def _passphrase() -> str:
    first = _hidden_input("Passphrase required: ")
    if first != _hidden_input("Confirm your passphrase: "):
        raise TreageError("Passphrases do not match. Try again.")
    return first


def _call_trezor(
    operation: Literal["encrypt", "decrypt"],
    value: bytes,
    path: str,
    label: str,
    *,
    ask_on_encrypt: bool = False,
) -> bytes:
    try:
        from trezorlib import client, exceptions, misc, tools
        from trezorlib.cli.ui import PIN_MATRIX_DESCRIPTION, ClickUI

        get_session = client.get_default_session
    except (ImportError, AttributeError) as exc:
        raise TreageError("Install trezor 0.20.2 in this Python environment.") from exc

    def pin(_: object) -> str:
        print(PIN_MATRIX_DESCRIPTION, file=sys.stderr)
        entry = _hidden_input("Please enter current PIN: ")
        if re.fullmatch("[ertdfgcvb]+", entry):
            return entry.translate(str.maketrans("ertdfgcvb", "789456123"))
        if not re.fullmatch("[1-9]+", entry):
            raise TreageError("Use only PIN positions from one layout.")
        return entry

    # trezorlib's packet logging can include the padded private key.
    previous_level = logging.root.manager.disable
    try:
        logging.disable(logging.CRITICAL)
        with (
            client.get_default_client(
                "Treage",
                pin_callback=pin,
                code_entry_callback=lambda: _hidden_input("Enter code from Trezor: "),
                button_callback=ClickUI().button_request,
            ) as device,
            closing(get_session(device, passphrase_callback=_passphrase)) as session,
        ):
            match operation:
                case "encrypt":
                    cipher = misc.encrypt_keyvalue
                case "decrypt":
                    cipher = misc.decrypt_keyvalue
            return cipher(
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


@contextmanager
def _temporary_output(directory: Path) -> Generator[IO[bytes], None, None]:
    # tempfile normalizes ".." before following symlinks.
    try:
        directory = directory.resolve(strict=True)
    except RuntimeError as exc:
        raise TreageError(
            "Check the destination directory for a symlink loop."
        ) from exc
    pending = None
    try:
        with NamedTemporaryFile(dir=directory, delete=False) as output:
            pending = Path(output.name)
            yield output.file
        pending = None
    finally:
        if pending is not None:
            try:
                pending.unlink(missing_ok=True)
            except OSError as exc:
                print(
                    f"treage: Temporary file cleanup failed ({_io_reason(exc)}). "
                    "Check the output directory for leftover plaintext after decryption.",
                    file=sys.stderr,
                )


def _is_occupied(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _publish(*outputs: tuple[IO[bytes], Path]) -> None:
    for temporary, _ in outputs:
        temporary.flush()
        os.fsync(temporary.fileno())
        temporary.close()
    try:
        for temporary, destination in outputs:
            os.rename(temporary.name, destination)
    except (OSError, KeyboardInterrupt):
        # An interrupt can arrive just after rename moves the file.
        for temporary, destination in outputs:
            try:
                if not _is_occupied(Path(temporary.name)):
                    destination.unlink(missing_ok=True)
            except OSError:
                print(
                    "treage: Cleanup incomplete. Check the output paths.",
                    file=sys.stderr,
                )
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
        if _is_occupied(path):
            raise TreageError(
                f"Destination {str(path)!r} already exists. Move it first."
            )


def _metadata_path(ciphertext: Path) -> Path:
    return ciphertext.with_name(ciphertext.name.removesuffix(".age") + ".treage")


def _read_metadata(metadata: Path) -> tuple[bytes, str, str, str]:
    with metadata.open("rb") as stream:
        raw = stream.read(MAX_METADATA_BYTES + 1)
    if len(raw) > MAX_METADATA_BYTES:
        raise TreageError("Oversized metadata. Select a .treage file up to 1 MiB.")
    try:
        document = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise TreageError("Invalid metadata. Check the UTF-8 JSON file.") from exc
    if not isinstance(document, dict):
        raise TreageError("Expected a JSON object in the metadata file.")
    version = document.get("version")
    if type(version) is not int or version != 1:
        raise TreageError("Unsupported metadata version. Expected version 1.")
    prompt = document.get("prompt")
    if prompt not in ("decrypt", "always"):
        raise TreageError("Invalid metadata prompt. Expected 'decrypt' or 'always'.")
    label = document.get("label")
    if not isinstance(label, str) or not re.fullmatch(r"[^\x00\ud800-\udfff]+", label):
        raise TreageError(
            "Invalid metadata label. Expected nonempty Unicode text without NUL."
        )
    path = document.get("derivationPath")
    if not isinstance(path, str) or not _valid_derivation_path(path):
        raise TreageError("Invalid metadata derivationPath. Check the BIP-32 path.")
    key = document.get("encryptedPrivateKey")
    if not isinstance(key, str) or not re.fullmatch(r"[0-9a-fA-F]{160}", key):
        raise TreageError("Invalid encryptedPrivateKey. Expected 160 hex digits.")
    return bytes.fromhex(key), path, label, prompt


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
    encrypted, path, label, prompt = _read_metadata(metadata)
    padded = _call_trezor(
        "decrypt", encrypted, path, label, ask_on_encrypt=prompt == "always"
    )
    if (
        not isinstance(padded, bytes)
        or not padded.endswith(PADDING)
        or not HYBRID_IDENTITY.fullmatch(identity := padded.removesuffix(PADDING))
    ):
        raise TreageError(
            "Invalid recovered identity. "
            "Check that the Trezor wallet and metadata match."
        )
    _run_age(
        ["age-keygen", "-y"],
        identity=identity,
        stdout=subprocess.DEVNULL,
        advice=(
            "Could not verify the recovered identity. "
            "Check that the Trezor wallet and metadata match."
        ),
    )
    with _temporary_output(plaintext.parent) as data:
        _run_age(
            ["age", "-d", "-i", "-", str(source.absolute())],
            identity=identity,
            stdout=data,
            advice=(
                "Check that the encrypted file and metadata match. "
                "The encrypted file may be damaged."
            ),
        )
        _publish((data, plaintext))


def _filename_key(path: Path) -> str:
    # Case folding can change combining marks, so normalize before and after.
    return normalize("NFD", normalize("NFD", path.name).casefold())


def _encrypt(source: Path, ciphertext: Path | None, metadata: Path | None) -> None:
    ciphertext = ciphertext or source.with_name(source.name + ".age")
    metadata = metadata or _metadata_path(ciphertext)
    _check_destinations(ciphertext, metadata)
    # Some filesystems treat names with different case or Unicode forms as identical.
    same_name = _filename_key(ciphertext) == _filename_key(metadata)
    if same_name and ciphertext.parent.samefile(metadata.parent):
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
        encrypted = _call_trezor("encrypt", identity + PADDING, DERIVATION_PATH, label)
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
                "recovery": RECOVERY,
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
    operations = parser.add_mutually_exclusive_group()
    operations.add_argument(
        "-e",
        "--encrypt",
        dest="operation",
        action="store_const",
        const=_encrypt,
        help="encrypt (default)",
    )
    operations.add_argument(
        "-d",
        "--decrypt",
        dest="operation",
        action="store_const",
        const=_decrypt,
        help="decrypt",
    )
    parser.set_defaults(operation=_encrypt)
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
        args.operation(args.file, args.output, args.metadata)
    except OSError as exc:
        print(
            f"treage: {_io_reason(exc)}. Cannot read or write files. "
            "Check permissions and disk space.",
            file=sys.stderr,
        )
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
