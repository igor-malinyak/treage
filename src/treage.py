"""Encrypt or decrypt one file with age and Trezor."""

__version__ = "1.0.0"

import argparse
import getpass
import json
import logging
import os
import re
import subprocess
import sys
import warnings
from collections.abc import Callable, Collection, Generator
from contextlib import closing, contextmanager
from enum import Enum, auto
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import IO, TYPE_CHECKING, Literal
from unicodedata import normalize

if TYPE_CHECKING:
    from trezorlib.cli.credentials import CredentialStore
    from trezorlib.client import TrezorClient
    from trezorlib.thp.credentials import Credential

INSTALL_TREZOR = "Reinstall Treage with its trezor dependency."
DERIVATION_PATH = "m/10011'/0'"
MAX_METADATA_BYTES = 1024 * 1024
HYBRID_IDENTITY = re.compile(rb"AGE-SECRET-KEY-PQ-1[AC-HJ-NP-Z02-9]{58}")
# A 77-byte identity always needs three bytes of PKCS#7 padding.
PADDING = b"\x03" * 3

RECOVERY = [
    "Use this .treage file and the matching .age file with the same Trezor wallet.",
    "Use the same passphrase if set. Check the label on the device before approval.",
    "Pipe 'trezorctl crypto decrypt-keyvalue' output to a trusted process.",
    "Use derivationPath as --address and prompt as --prompt.",
    "Pass label as KEY and encryptedPrivateKey as VALUE.",
    "Remove the final LF or CRLF, then check and strip PKCS#7 padding (hex 03 03 03).",
    "Check one 77-byte hybrid age identity with 'age-keygen -y'.",
    "Pipe the same private key to 'age -d -i -' with the .age file as input.",
    "Never display or save the private key.",
]


class TreageError(Exception):
    """A diagnostic safe to display to the user."""


def _io_reason(exc: OSError) -> str:
    if not isinstance(exc.errno, int):
        return "I/O error"
    return f"[Errno {exc.errno}] {os.strerror(exc.errno)}"


class _AgeOperation(Enum):
    GENERATE = auto()
    VALIDATE = auto()
    ENCRYPT = auto()
    DECRYPT = auto()


class _Age:
    def __init__(self, directory: str) -> None:
        root = Path(directory)
        suffix = ".exe" if os.name == "nt" else ""
        self.age = root / ("age" + suffix)
        self.keygen = root / ("age-keygen" + suffix)
        if (
            not root.is_absolute()
            or not directory.isprintable()
            or not all(
                tool.is_file() and os.access(tool, os.X_OK)
                for tool in (self.age, self.keygen)
            )
        ):
            raise TreageError(
                "Set TREAGE_AGE_DIR to an absolute directory containing executable "
                "age and age-keygen."
            )

    def _run(
        self,
        operation: _AgeOperation,
        *,
        stdout: IO[bytes] | int,
        identity: bytes | None = None,
        source: Path | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        advice = "Check age 1.3.0+ and file permissions."
        match operation:
            case _AgeOperation.GENERATE if identity is None and source is None:
                tool = self.keygen
                command = [str(tool), "-pq"]
            case _AgeOperation.VALIDATE if identity is not None and source is None:
                tool = self.keygen
                command = [str(tool), "-y"]
                advice = (
                    "Could not verify the recovered identity. "
                    "Check that the Trezor wallet and metadata match."
                )
            case _AgeOperation.ENCRYPT | _AgeOperation.DECRYPT if (
                identity is not None and source is not None
            ):
                tool = self.age
                flag = "-e" if operation is _AgeOperation.ENCRYPT else "-d"
                command = [str(tool), flag, "-i", "-", str(source.absolute())]
                if operation is _AgeOperation.DECRYPT:
                    advice = (
                        "Check that the encrypted file and metadata match. "
                        "The encrypted file may be damaged."
                    )
            case _:
                raise ValueError("Invalid age operation")
        try:
            # Fixed tools and flags, absolute paths, no shell or PATH lookup.
            # Private identities go through stdin only.
            return subprocess.run(  # noqa: S603
                command,
                input=identity + b"\n" if identity is not None else None,
                stdout=stdout,
                stderr=subprocess.DEVNULL,
                check=True,
            )
        except subprocess.CalledProcessError as exc:
            raise TreageError(
                f"{tool.stem} failed with status {exc.returncode}. {advice}"
            ) from exc
        except OSError as exc:
            raise TreageError(
                f"{_io_reason(exc)}. Check {tool.stem} in TREAGE_AGE_DIR."
            ) from exc

    def generate_identity(self) -> bytes:
        result = self._run(_AgeOperation.GENERATE, stdout=subprocess.PIPE)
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

    def validate_identity(self, identity: bytes) -> None:
        self._run(_AgeOperation.VALIDATE, identity=identity, stdout=subprocess.DEVNULL)

    def encrypt(self, source: Path, identity: bytes, output: IO[bytes]) -> None:
        self._run(
            _AgeOperation.ENCRYPT, source=source, identity=identity, stdout=output
        )

    def decrypt(self, source: Path, identity: bytes, output: IO[bytes]) -> None:
        self._run(
            _AgeOperation.DECRYPT, source=source, identity=identity, stdout=output
        )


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


@contextmanager
def _credential_store(action: str) -> Generator["CredentialStore", None, None]:
    try:
        from trezorlib.cli.credentials import CredentialStore
    except ImportError as exc:
        raise TreageError(INSTALL_TREZOR) from exc

    try:
        yield CredentialStore(app_name="Treage", config_appname="treage")
    # Avoid exposing backend error details that might contain sensitive data.
    except Exception as exc:
        raise TreageError(
            f"Could not {action} Treage pairing data. "
            "Check the credential store and its permissions, then retry."
        ) from exc


def _load_credentials() -> Collection["Credential"]:
    with _credential_store("read") as store:
        return store.list()


@contextmanager
def _trezor() -> Generator["TrezorClient", None, None]:
    try:
        from trezorlib import client, exceptions
        from trezorlib.cli.ui import PIN_MATRIX_DESCRIPTION, ClickUI
        from trezorlib.thp.client import TrezorClientThp

        get_client = client.get_client
    except (ImportError, AttributeError) as exc:
        raise TreageError(INSTALL_TREZOR) from exc

    def _pin(_: object) -> str:
        print(PIN_MATRIX_DESCRIPTION, file=sys.stderr)
        entry = _hidden_input("Please enter current PIN: ")
        if re.fullmatch("[ertdfgcvb]+", entry):
            return entry.translate(str.maketrans("ertdfgcvb", "789456123"))
        if not re.fullmatch("[1-9]+", entry):
            raise TreageError("Use only PIN positions from one layout.")
        return entry

    try:
        transport = client.get_transport(os.getenv("TREZOR_PATH"), prefix_search=True)
        app = client.AppManifest(
            app_name="Treage",
            credentials=_load_credentials,
            pin_callback=_pin,
            button_callback=ClickUI().button_request,
        )
        device = get_client(app, transport)
        device.connect()
        try:
            yield device
        finally:
            # Interrupted code entry can leave trezorlib's pairing session open.
            if isinstance(device, TrezorClientThp) and device.pairing.opened:
                device.pairing.abort()
    except exceptions.Cancelled as exc:
        raise TreageError("Trezor operation cancelled.") from exc
    except OSError as exc:
        raise TreageError(
            f"Trezor failed. {_io_reason(exc)}. "
            "Check the connection and credential store, then retry."
        ) from exc
    # Only WebUSB loads usb1. Its open call can raise USBError directly.
    except getattr(sys.modules.get("usb1"), "USBError", ()) as exc:
        raise TreageError("Trezor failed. Check the USB connection.") from exc
    except TreageError:
        raise
    # trezorlib reads credentials lazily. Backend exceptions can include secrets.
    except Exception as exc:
        raise TreageError(
            "Trezor failed. Check the connection, credential store, PIN "
            "and wallet settings, then retry."
        ) from exc


def _pairing_code() -> str:
    code = _hidden_input("Enter code from Trezor: ")
    if not re.fullmatch("[0-9]{6}", code):
        raise TreageError(
            "Run 'treage -p' again and enter the six-digit code shown on your Trezor."
        )
    return code


def _pair() -> None:
    with _trezor() as device:
        from trezorlib.thp.client import TrezorClientThp
        from trezorlib.thp.pairing import default_pairing_flow

        if not isinstance(device, TrezorClientThp):
            print("No pairing needed.")
            return
        if device.pairing.is_paired():
            device.pairing.finish()
            print("Treage is already paired.")
            return
        credential = default_pairing_flow(
            device.pairing,
            code_entry_callback=_pairing_code,
            request_credential=True,
        )
        with _credential_store("save") as store:
            store.add(credential)
        print("Treage pairing saved.")


def _forget() -> None:
    with _credential_store("clear") as store:
        store.clear()
    print("Treage pairings forgotten on this host.")


def _call_trezor(
    operation: Literal["encrypt", "decrypt"],
    value: bytes,
    path: str,
    label: str,
    *,
    ask_on_encrypt: bool = False,
) -> bytes:
    with _trezor() as device:
        from trezorlib import client, misc, tools

        if not device.pairing.is_paired():
            raise TreageError("Trezor pairing required. Run 'treage -p'.")
        device.pairing.finish()
        with (
            device,
            closing(
                client.get_default_session(device, passphrase_callback=_passphrase)
            ) as session,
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
    age = _Age(os.environ.get("TREAGE_AGE_DIR", ""))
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
    age.validate_identity(identity)
    with _temporary_output(plaintext.parent) as data:
        age.decrypt(source, identity, data)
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
    label = f"Treage: private key for {source.name}"
    age = _Age(os.environ.get("TREAGE_AGE_DIR", ""))
    identity = age.generate_identity()
    with (
        _temporary_output(ciphertext.parent) as data,
        _temporary_output(metadata.parent) as info,
    ):
        encrypted = _call_trezor("encrypt", identity + PADDING, DERIVATION_PATH, label)
        if len(encrypted) != 80 or identity in encrypted:
            raise TreageError(
                "Invalid encrypted private key. Check your Trezor and retry."
            )
        age.encrypt(source, identity, data)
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
        prog="treage",
        description=__doc__,
        allow_abbrev=False,
        epilog=(
            "Run 'treage -p' once before using a Trezor that supports the "
            "Trezor–Host Protocol (THP)."
        ),
    )
    parser.add_argument(
        "-v", "--version", action="version", version=f"%(prog)s {__version__}"
    )
    operations = parser.add_mutually_exclusive_group()

    def add_operation(
        short: str,
        long: str,
        handler: Callable[..., None],
        help: str,
    ) -> None:
        operations.add_argument(
            short,
            long,
            dest="operation",
            action="store_const",
            const=(handler, f"{short}/{long}"),
            help=help,
        )

    add_operation("-e", "--encrypt", _encrypt, "encrypt file (default)")
    add_operation("-d", "--decrypt", _decrypt, "decrypt file")
    add_operation(
        "-p", "--pair", _pair, "pair with a Trezor and save the pairing locally"
    )
    add_operation("-f", "--forget", _forget, "forget all Treage pairings on this host")
    parser.add_argument(
        "-o", "--output", type=_file_path, help="ciphertext or plaintext destination"
    )
    parser.add_argument(
        "-m",
        "--metadata",
        type=_file_path,
        help="metadata file to write on encryption or read on decryption",
    )
    parser.add_argument("file", type=_file_path, nargs="?")
    args = parser.parse_args(argv)
    operation, flag = args.operation or (_encrypt, None)
    # Disable logging while handling private keys and pairing credentials.
    previous_level = logging.root.manager.disable
    try:
        logging.disable(logging.CRITICAL)
        if operation in (_pair, _forget):
            for value, name in (
                (args.file, "file"),
                (args.output, "-o/--output"),
                (args.metadata, "-m/--metadata"),
            ):
                if value is not None:
                    parser.error(f"argument {name}: not allowed with argument {flag}")
            operation()
            return 0
        if args.file is None:
            parser.error("encryption and decryption require a file")
        if not args.file.is_file():
            raise TreageError("Select an existing regular file.")
        operation(args.file, args.output, args.metadata)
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
    finally:
        logging.disable(previous_level)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
