import errno
import getpass
import io
import json
import logging
import os
import subprocess
import sys
import unittest
import warnings
from contextlib import chdir, redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest.mock import MagicMock, PropertyMock, patch

from trezorlib.client import AppManifest
from trezorlib.thp.client import TrezorClientThp
from trezorlib.thp.credentials import StaticCredential

import treage


class CommandTests(unittest.TestCase):
    def _run_without_dependencies(self, flag: str) -> str:
        blocked = {
            name: None
            for name in sys.modules
            if name == "trezorlib" or name.startswith("trezorlib.")
        }
        with (
            patch.dict(sys.modules, blocked),
            patch("subprocess.run") as run,
            redirect_stdout(io.StringIO()) as out,
            self.assertRaises(SystemExit) as exit,
        ):
            treage.main([flag])
        self.assertEqual(exit.exception.code, 0)
        run.assert_not_called()
        return out.getvalue()

    def test_version_needs_no_dependencies(self) -> None:
        for flag in ("-v", "--version"):
            output = self._run_without_dependencies(flag)
            self.assertEqual(output, f"treage {treage.__version__}\n")

    def test_help_lists_all_options_without_dependencies(self) -> None:
        for flag in ("-h", "--help"):
            help_text = self._run_without_dependencies(flag)
            for option in (
                "-h, --help",
                "-v, --version",
                "-e, --encrypt",
                "-d, --decrypt",
                "-p, --pair",
                "-f, --forget",
            ):
                self.assertIn(option, help_text)
            self.assertRegex(help_text, r"-o(?: OUTPUT)?, --output OUTPUT")
            self.assertRegex(help_text, r"-m(?: METADATA)?, --metadata METADATA")
            self.assertIn("treage -p", help_text)
            self.assertIn("THP", help_text)


IDENTITY = b"AGE-SECRET-KEY-PQ-1" + b"Q" * 58
INVALID_IDENTITY = (
    "Invalid recovered identity. Check that the Trezor wallet and metadata match."
)
VERIFICATION_FAILED = (
    "Could not verify the recovered identity. "
    "Check that the Trezor wallet and metadata match."
)
DECRYPTION_FAILED = (
    "Check that the encrypted file and metadata match. "
    "The encrypted file may be damaged."
)


class DeviceError(Exception):
    pass


class Cancelled(DeviceError):
    pass


class FileTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(chdir(directory))
        self.tools = Path(self.enterContext(TemporaryDirectory(prefix="age tools ")))
        suffix = ".exe" if os.name == "nt" else ""
        self.age = str(self.tools / ("age" + suffix))
        self.keygen = str(self.tools / ("age-keygen" + suffix))
        for tool in (self.age, self.keygen):
            Path(tool).touch(mode=0o700)
        self.enterContext(patch.dict(os.environ, TREAGE_AGE_DIR=str(self.tools)))
        self.source = Path("backup.zip")
        self.source.write_bytes(b"source")
        self.ciphertext = Path("backup.zip.age")
        self.metadata = Path("backup.zip.treage")
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))
        self.device = MagicMock()
        self.device.exceptions.TrezorException = DeviceError
        self.device.exceptions.Cancelled = Cancelled
        self.device.misc.encrypt_keyvalue.return_value = b"\xba" * 80
        self.ui = MagicMock(PIN_MATRIX_DESCRIPTION="PIN layout")
        self.credential_store = MagicMock()
        self.store = self.credential_store.return_value
        self.pairing = MagicMock()
        modules = {
            "trezorlib": self.device,
            "trezorlib.cli.ui": self.ui,
            "trezorlib.thp.pairing": self.pairing,
            "trezorlib.cli.credentials": MagicMock(
                CredentialStore=self.credential_store
            ),
        }
        self.enterContext(patch.dict("sys.modules", modules))
        self.fail_age = False
        self.expected_key = IDENTITY
        self.key = b"# created: test\r\n" + IDENTITY + b"\r\n"
        self.subprocess_run = self.enterContext(
            patch("subprocess.run", side_effect=self.process)
        )

    def invoke(self, args: list[str]) -> int:
        for stream in (self.out, self.err):
            stream.seek(0)
            stream.truncate()
        return treage.main(args)

    def fail_rename_after_close(self, temp: str | Path, destination: Path) -> None:
        output = self.subprocess_run.call_args.kwargs["stdout"]
        self.assertTrue(output.closed)
        self.assertEqual(Path(temp), Path(output.name))
        raise PermissionError(errno.EACCES, IDENTITY.decode(), destination)

    def process(
        self, args: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        raise AssertionError(args)


class AgeTests(FileTests):
    def test_only_age_operations_can_start_a_process(self) -> None:
        tools = treage._Age(str(self.tools))
        invalid: list[Any] = ["GENERATE", "-pq", Path(self.age), [self.keygen, "-pq"]]
        for operation in invalid:
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                tools._run(operation, stdout=subprocess.PIPE)
        self.subprocess_run.assert_not_called()

    def test_rejects_inconsistent_age_inputs(self) -> None:
        tools = treage._Age(str(self.tools))
        with self.assertRaises(ValueError):
            tools._run(
                treage._AgeOperation.GENERATE, identity=IDENTITY, stdout=subprocess.PIPE
            )
        with self.assertRaises(ValueError):
            tools._run(
                treage._AgeOperation.DECRYPT, identity=IDENTITY, stdout=subprocess.PIPE
            )
        self.subprocess_run.assert_not_called()


class PairingTests(FileTests):
    def setUp(self) -> None:
        super().setUp()
        self.credential = StaticCredential(b"T" * 32, b"H" * 32, b"paired")
        self.pairing.default_pairing_flow.return_value = self.credential
        self.saved: list[StaticCredential] = []
        self.store.add.side_effect = lambda item: self.saved.insert(0, item)
        self.store.list.side_effect = self.saved.copy
        self.store.clear.side_effect = self.saved.clear
        self.device.client.AppManifest.side_effect = AppManifest
        self.device.client.get_client.side_effect = self.connect
        self.device.misc.decrypt_keyvalue.return_value = IDENTITY + b"\x03" * 3

    def connect(self, app: AppManifest, transport: object) -> MagicMock:
        self.assertEqual(app.app_name, "Treage")
        device = MagicMock(spec=TrezorClientThp)
        device.pairing = MagicMock(opened=False)
        device.pairing.is_paired.return_value = False
        # trezorlib offers only the first credential matching this device.
        for item in app.get_credentials():
            if item.trezor_pubkey == self.credential.trezor_pubkey:
                device.pairing.is_paired.return_value = (
                    item.host_privkey == self.credential.host_privkey
                    and item.credential == self.credential.credential
                )
                break
        return device

    def process(
        self, args: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        if args[:2] == [self.keygen, "-pq"]:
            return subprocess.CompletedProcess(args, 0, stdout=self.key)
        if args[0] == self.age:
            kwargs["stdout"].write(b"ciphertext" if "-e" in args else b"source")
        return subprocess.CompletedProcess(args, 0)

    def test_forget_clears_only_treage_pairings_without_a_device_or_age(self) -> None:
        self.saved.extend(
            [self.credential, replace(self.credential, trezor_pubkey=b"B" * 32)]
        )
        for flag in ("-f", "--forget"):
            with self.subTest(flag=flag):
                self.assertEqual(self.invoke([flag]), 0)
                self.credential_store.assert_called_with(
                    app_name="Treage", config_appname="treage"
                )
                self.assertEqual(self.saved, [])
                self.assertEqual(self.source.read_bytes(), b"source")
        self.device.client.get_transport.assert_not_called()
        self.subprocess_run.assert_not_called()

    def test_pairing_flags_report_the_conflicting_file_argument(self) -> None:
        for flag, name in [("-p", "-p/--pair"), ("--forget", "-f/--forget")]:
            for args, conflict in [
                (["backup.zip"], "file"),
                (["-o", "result"], "-o/--output"),
                (["--metadata", "info"], "-m/--metadata"),
            ]:
                with self.subTest(flag=flag, args=args):
                    with self.assertRaises(SystemExit) as error:
                        self.invoke([flag, *args])
                    self.assertEqual(error.exception.code, 2)
                    self.assertIn(
                        f"argument {conflict}: not allowed with argument {name}",
                        self.err.getvalue(),
                    )
        self.credential_store.assert_not_called()
        self.device.client.get_transport.assert_not_called()

    def test_rejects_conflicting_operations_and_missing_files(self) -> None:
        for args in (
            ["-p", "--forget"],
            ["-f", "-e"],
            ["-df"],
            ["--pair", "-d"],
            ["-ep"],
            [],
            ["--encrypt"],
            ["--decrypt"],
        ):
            with self.subTest(args=args):
                with self.assertRaises(SystemExit) as error:
                    self.invoke(args)
                self.assertEqual(error.exception.code, 2)
        self.credential_store.assert_not_called()
        self.device.client.get_transport.assert_not_called()
        self.subprocess_run.assert_not_called()

    def test_pair_saves_immediately_without_a_file_or_age(self) -> None:
        def pair(controller: object, **options: Any) -> StaticCredential:
            self.assertTrue(options["request_credential"])
            self.assertEqual(options["code_entry_callback"](), "654321")
            return self.credential

        self.pairing.default_pairing_flow.side_effect = pair
        with patch("getpass.getpass", return_value="654321") as prompt:
            self.assertEqual(self.invoke(["--pair"]), 0)
        prompt.assert_called_once_with("Enter code from Trezor: ")
        self.subprocess_run.assert_not_called()
        self.device.client.get_default_session.assert_not_called()
        self.credential_store.assert_called_with(
            app_name="Treage", config_appname="treage"
        )
        self.assertEqual(self.saved, [self.credential])
        self.assertIn("saved", self.out.getvalue())

    def test_unpaired_file_operations_stop_without_starting_pairing(self) -> None:
        self.assertEqual(self.invoke([str(self.source)]), 1)
        self.assertIn("treage -p", self.err.getvalue())
        self.assertNotIn(
            self.age, [call.args[0][0] for call in self.subprocess_run.call_args_list]
        )
        self.assertEqual(set(Path(".").iterdir()), {self.source})
        self.assertEqual(self.invoke(["-p"]), 0)
        self.assertEqual(self.invoke([str(self.source)]), 0)
        self.source.unlink()
        self.assertEqual(self.invoke(["--forget"]), 0)
        self.assertEqual(self.invoke(["-d", str(self.ciphertext)]), 1)
        self.assertIn("treage -p", self.err.getvalue())
        self.assertEqual(set(Path(".").iterdir()), {self.ciphertext, self.metadata})
        self.pairing.default_pairing_flow.assert_called_once()
        self.device.misc.decrypt_keyvalue.assert_not_called()

    def test_store_errors_explain_how_to_retry_without_exposing_secrets(self) -> None:
        for flag, operation, message in [
            ("-p", self.store.list, "read"),
            ("-p", self.store.add, "save"),
            ("-f", self.store.clear, "clear"),
        ]:
            with self.subTest(message=message):
                operation.side_effect = PermissionError("secret")
                self.assertEqual(self.invoke([flag]), 1)
                self.assertIn(message, self.err.getvalue())
                self.assertIn("credential store", self.err.getvalue())
                self.assertIn("retry", self.err.getvalue())
                self.assertNotIn("secret", self.err.getvalue())
                self.assertEqual(self.out.getvalue(), "")
                self.assertEqual(self.saved, [])
                self.store.list.side_effect = self.saved.copy

    def test_forget_requires_trezorlib(self) -> None:
        with patch.dict("sys.modules", {"trezorlib.cli.credentials": None}):
            self.assertEqual(self.invoke(["-f"]), 1)
        self.assertIn("Reinstall Treage", self.err.getvalue())

    def test_error_reading_a_matched_credential_is_reported_safely(self) -> None:
        entry = MagicMock(trezor_pubkey=self.credential.trezor_pubkey)
        for error in (Exception, PermissionError):
            with self.subTest(error=error):
                type(entry).host_privkey = PropertyMock(side_effect=error("secret"))
                self.store.list.side_effect = [[entry]]
                self.assertEqual(self.invoke([str(self.source)]), 1)
                self.assertIn("credential store", self.err.getvalue())
                self.assertIn("retry", self.err.getvalue())
                self.assertNotIn("secret", self.err.getvalue())
                self.assertEqual(set(Path(".").iterdir()), {self.source})
        self.pairing.default_pairing_flow.assert_not_called()

    def test_invalid_pairing_code_is_not_echoed_or_mistaken_for_a_pin(self) -> None:
        def pair(controller: object, **options: Any) -> None:
            options["code_entry_callback"]()
            self.fail("Invalid code submitted")

        self.pairing.default_pairing_flow.side_effect = pair
        with patch("getpass.getpass", return_value="1234X6"):
            self.assertEqual(self.invoke(["-p"]), 1)
        self.assertIn("six-digit", self.err.getvalue())
        self.assertIn("treage -p", self.err.getvalue())
        self.assertNotIn("1234X6", self.err.getvalue())
        self.store.add.assert_not_called()

    def test_cancelled_pairing_leaves_no_credential(self) -> None:
        self.pairing.default_pairing_flow.side_effect = Cancelled("secret")
        self.assertEqual(self.invoke(["-p"]), 1)
        self.assertIn("cancel", self.err.getvalue())
        self.assertNotIn("secret", self.err.getvalue())
        self.store.add.assert_not_called()

    def test_pairing_is_reused_and_can_be_replaced_after_rejection(self) -> None:
        self.assertEqual(self.invoke(["-p"]), 0)
        self.assertEqual(self.invoke([str(self.source)]), 0)
        self.source.unlink()
        for path in (self.ciphertext, self.metadata):
            self.assertNotIn(self.credential.host_privkey.hex(), path.read_text())
        self.credential = replace(self.credential, credential=b"replacement")
        self.pairing.default_pairing_flow.return_value = self.credential
        self.assertEqual(self.invoke(["-d", str(self.ciphertext)]), 1)
        self.assertIn("treage -p", self.err.getvalue())
        self.assertFalse(self.source.exists())
        self.pairing.default_pairing_flow.assert_called_once()
        self.assertEqual(self.invoke(["-p"]), 0)
        self.assertEqual(self.invoke(["-d", str(self.ciphertext)]), 0)
        self.assertEqual(self.source.read_bytes(), b"source")
        self.assertEqual(self.pairing.default_pairing_flow.call_count, 2)
        self.assertEqual(self.store.add.call_count, 2)

    def test_paired_device_receives_the_original_label_after_renaming(self) -> None:
        self.assertEqual(self.invoke(["-p"]), 0)
        self.assertEqual(self.invoke([str(self.source)]), 0)
        self.ciphertext.rename("archive.age")
        self.metadata.rename("archive.treage")

        self.assertEqual(self.invoke(["-d", "archive.age"]), 0)
        self.assertEqual(
            self.device.misc.decrypt_keyvalue.call_args.args[2],
            "Treage: private key for backup.zip",
        )

    def test_pair_is_idempotent_on_a_paired_device(self) -> None:
        self.assertEqual(self.invoke(["-p"]), 0)
        self.assertEqual(self.invoke(["--pair"]), 0)
        self.assertIn("already paired", self.out.getvalue())
        self.pairing.default_pairing_flow.assert_called_once()
        self.store.add.assert_called_once_with(self.credential)

    def test_non_thp_device_never_needs_storage_or_pairing(self) -> None:
        self.device.client.get_client.side_effect = None
        self.device.client.get_client.return_value.pairing.is_paired.return_value = True
        self.assertEqual(self.invoke(["-p"]), 0)
        self.assertIn("No pairing needed", self.out.getvalue())
        Path("pair").write_bytes(b"source")
        self.assertEqual(self.invoke(["pair"]), 0)
        self.assertEqual(self.invoke(["-d", "pair.age", "-o", "restored"]), 0)
        self.assertEqual(Path("restored").read_bytes(), b"source")
        self.credential_store.assert_not_called()
        self.pairing.default_pairing_flow.assert_not_called()


class DecryptionTests(FileTests):
    def test_missing_age_configuration_stops_before_private_key_release(self) -> None:
        del os.environ["TREAGE_AGE_DIR"]
        self.assert_failure("TREAGE_AGE_DIR")
        self.device.client.get_client.assert_not_called()
        self.subprocess_run.assert_not_called()

    def test_age_writes_plaintext_in_the_physical_destination_directory(self) -> None:
        safe = Path("safe")
        (safe / "child").mkdir(parents=True)
        other = Path("other")
        other.mkdir()
        (other / "link").symlink_to("../safe/child", target_is_directory=True)
        args = ["-d", "-o", "other/link/../restored", str(self.ciphertext)]
        self.assertEqual(self.invoke(args), 0)
        self.assertEqual((safe / "restored").read_bytes(), b"plaintext")
        stdout = self.subprocess_run.call_args.kwargs["stdout"]
        self.assertTrue(Path(stdout.name).parent.samefile(safe))
        self.assertCountEqual(other.iterdir(), [other / "link"])

    def test_metadata_override_keeps_all_but_the_last_age_suffix(self) -> None:
        self.ciphertext = self.ciphertext.rename("archive.age.age")
        metadata = self.metadata.rename("-renamed")
        args = ["-d", str(self.ciphertext), "-m", "./-renamed"]
        self.assertEqual(self.invoke(args), 0)
        self.assertEqual(Path("archive.age").read_bytes(), b"plaintext")
        self.assertEqual(json.loads(metadata.read_bytes()), self.document)

    def test_rejects_metadata_pointing_to_the_ciphertext(self) -> None:
        self.ciphertext.write_bytes(self.metadata.read_bytes())
        self.metadata.unlink()
        self.metadata.symlink_to(self.ciphertext)
        self.assertNotEqual(self.invoke(["-d", str(self.ciphertext)]), 0)
        self.assertIn("different", self.err.getvalue())
        self.device.client.get_transport.assert_not_called()
        self.assertFalse(self.source.exists())

    def test_output_override_keeps_metadata_beside_the_ciphertext(self) -> None:
        self.ciphertext = self.ciphertext.rename("archive.dat")
        self.metadata.rename("archive.dat.treage")
        args = ["--output=-new", "archive.dat", "--decrypt"]
        self.assertEqual(self.invoke(args), 0)
        self.assertEqual(Path("-new").read_bytes(), b"plaintext")

    def test_restore_renamed_pair_from_separate_directories(self) -> None:
        Path("data").mkdir()
        Path("keys").mkdir()
        self.ciphertext = self.ciphertext.rename("data/copy.bin")
        metadata = self.metadata.rename("keys/metadata")
        args = [
            "-d",
            "--metadata",
            str(metadata),
            str(self.ciphertext),
            "-o",
            "./-restored.txt",
        ]
        self.assertEqual(self.invoke(args), 0)
        self.assertEqual(Path("-restored.txt").read_bytes(), b"plaintext")
        self.assertEqual(self.ciphertext.read_bytes(), b"ciphertext")
        self.assertEqual(json.loads(metadata.read_bytes()), self.document)
        self.assertFalse(Path("original.zip").exists())

    def setUp(self) -> None:
        super().setUp()
        self.source.unlink()
        self.ciphertext.write_bytes(b"ciphertext")
        self.document: dict[str, object] = {
            "version": 1,
            "derivationPath": "m/10011'/0'",
            "label": "Treage: original.zip",
            "encryptedPrivateKey": "ba" * 80,
            "prompt": "decrypt",
        }
        self.metadata.write_text(json.dumps(self.document), encoding="utf-8")
        self.device.misc.decrypt_keyvalue.return_value = IDENTITY + b"\x03" * 3

    def process(
        self, args: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        self.assertEqual(kwargs["input"], IDENTITY + b"\n")
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
        self.assertNotIn(IDENTITY.decode(), str(kwargs.get("env")))
        self.assertTrue(kwargs["check"])
        if args[0] == self.keygen:
            self.assertEqual(args, [self.keygen, "-y"])
            self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
            return subprocess.CompletedProcess(args, 0)
        self.assertEqual(
            args, [self.age, "-d", "-i", "-", str(self.ciphertext.absolute())]
        )
        self.assertFalse(self.source.exists())
        self.assertEqual(os.fstat(kwargs["stdout"].fileno()).st_mode & 0o077, 0)
        kwargs["stdout"].write(b"plaintext")
        return subprocess.CompletedProcess(args, 0)

    def test_recovers_renamed_pair_after_confirming_the_legacy_label(self) -> None:
        self.assertEqual(self.invoke(["-d", str(self.ciphertext)]), 0)
        self.assertEqual(self.source.read_bytes(), b"plaintext")
        self.assertEqual(self.ciphertext.read_bytes(), b"ciphertext")
        self.assertEqual(json.loads(self.metadata.read_bytes()), self.document)
        self.device.tools.parse_path.assert_called_once_with("m/10011'/0'")
        session = self.device.client.get_default_session.return_value
        self.device.misc.decrypt_keyvalue.assert_called_once_with(
            session,
            self.device.tools.parse_path.return_value,
            "Treage: original.zip",
            b"\xba" * 80,
            ask_on_encrypt=False,
            ask_on_decrypt=True,
        )
        session.close.assert_called_once_with()
        self.assertNotIn(IDENTITY.decode(), self.err.getvalue() + self.out.getvalue())
        for path in Path(".").iterdir():
            self.assertNotIn(IDENTITY, path.read_bytes())

    def test_manual_metadata_preserves_both_flags_and_ignores_instructions(
        self,
    ) -> None:
        self.document.update(
            derivationPath="m/123'/1h/4",
            label="  Wallet 🔑  ",
            encryptedPrivateKey="BA" * 80,
            prompt="always",
            recovery=["exit 1"],
            extra={"future": True},
        )
        self.metadata.write_text(json.dumps(self.document), encoding="utf-8")
        self.ciphertext = self.ciphertext.rename("archive.age")
        self.metadata.rename("archive.treage")
        self.source = Path("archive")
        self.assertEqual(self.invoke([str(self.ciphertext.absolute()), "--decrypt"]), 0)
        self.assertEqual(self.source.read_bytes(), b"plaintext")
        self.device.tools.parse_path.assert_called_once_with("m/123'/1h/4")
        self.device.misc.decrypt_keyvalue.assert_called_once_with(
            self.device.client.get_default_session.return_value,
            self.device.tools.parse_path.return_value,
            "  Wallet 🔑  ",
            b"\xba" * 80,
            ask_on_encrypt=True,
            ask_on_decrypt=True,
        )

    def assert_failure(self, message: str) -> None:
        metadata = self.metadata.read_bytes()
        self.assertNotEqual(self.invoke(["-d", str(self.ciphertext)]), 0)
        self.assertIn(message, self.err.getvalue())
        self.assertNotIn(IDENTITY.decode(), self.err.getvalue() + self.out.getvalue())
        self.assertEqual(self.metadata.read_bytes(), metadata)
        self.assertEqual(self.ciphertext.read_bytes(), b"ciphertext")
        self.assertCountEqual(Path(".").iterdir(), [self.metadata, self.ciphertext])

    def test_rejects_invalid_fields_before_contacting_the_device(self) -> None:
        for field, invalid in {
            "prompt": ["never", "encrypt", "other", [], None],
            "version": [True, 1.0, "1", 2],
            "label": [42, "", "bad\x00label", "\udfff"],
            "derivationPath": [
                [],
                "",
                "m/",
                "m/-1'",
                "m/2147483648",
                "m/1//2",
                "m/1x",
                "m" + "/1" * 256,
            ],
            "encryptedPrivateKey": [9, "ab" * 79, "ab" * 81, "zz" * 80, "ba " * 80],
        }.items():
            for value in [*invalid, ...]:
                with self.subTest(field=field, value=value):
                    document = self.document.copy()
                    if value is ...:
                        del document[field]
                    else:
                        document[field] = value
                    self.metadata.write_text(json.dumps(document), encoding="utf-8")
                    self.assert_failure(field)
                    if value == "\udfff":
                        self.assertIn("Unicode", self.err.getvalue())
                    self.device.client.get_transport.assert_not_called()
                    self.subprocess_run.assert_not_called()

    def test_metadata_limit_is_one_mib(self) -> None:
        data = self.metadata.read_bytes().ljust(1024 * 1024)
        self.metadata.write_bytes(data + b" ")
        self.assert_failure("1 MiB")
        self.device.client.get_transport.assert_not_called()
        self.metadata.write_bytes(data)
        self.assertEqual(self.invoke(["-d", str(self.ciphertext)]), 0)

    def test_rejects_malformed_metadata_before_device_access(self) -> None:
        for data in [b"{", b"[]", b"\xff", b"[" * 2000]:
            with self.subTest(size=len(data)):
                self.metadata.write_bytes(data)
                self.assert_failure("metadata")
                self.device.client.get_transport.assert_not_called()

    def test_rejects_invalid_padding_or_identity_before_starting_a_process(
        self,
    ) -> None:
        for padded in [
            None,
            b"",
            IDENTITY,
            IDENTITY + b"\x03\x00\x03",
            IDENTITY + b"\x03" * 4,
            IDENTITY + b"\n" + IDENTITY + b"\x03" * 3,
            b"AGE-SECRET-KEY-1" + b"Q" * 61 + b"\x03" * 3,
            b"AGE-PLUGIN-FAKE-1" + b"Q" * 60 + b"\x03" * 3,
            IDENTITY[:-1] + b"\xff\x03\x03\x03",
            IDENTITY[:-1] + b"B\x03\x03\x03",
        ]:
            with self.subTest(padded=padded):
                self.device.misc.decrypt_keyvalue.return_value = padded
                self.assert_failure(INVALID_IDENTITY)
                self.subprocess_run.assert_not_called()

    def test_bad_checksum_never_reaches_age(self) -> None:
        def reject(args: list[str], **kwargs: Any) -> None:
            self.assertEqual(args, [self.keygen, "-y"])
            self.process(args, **kwargs)
            raise subprocess.CalledProcessError(1, args, stderr=IDENTITY)

        self.subprocess_run.side_effect = reject
        self.assert_failure(VERIFICATION_FAILED)

    def test_failed_age_discards_partial_plaintext_and_reports_possible_damage(
        self,
    ) -> None:
        def fail(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
            result = self.process(args, **kwargs)
            if args[0] == self.age:
                raise subprocess.CalledProcessError(1, args, stderr=IDENTITY)
            return result

        self.subprocess_run.side_effect = fail
        self.assert_failure(DECRYPTION_FAILED)
        self.assertNotIn("wallet", self.err.getvalue())
        self.assertNotIn("passphrase", self.err.getvalue())

    def test_cleanup_failure_preserves_age_error_and_warns_about_plaintext(
        self,
    ) -> None:
        def fail(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
            result = self.process(args, **kwargs)
            if args[0] == self.age:
                raise subprocess.CalledProcessError(17, args, stderr=IDENTITY)
            return result

        self.subprocess_run.side_effect = fail
        error = PermissionError(errno.EACCES, IDENTITY.decode())
        with patch.object(Path, "unlink", side_effect=error):
            self.assertNotEqual(self.invoke(["-d", str(self.ciphertext)]), 0)
        diagnostic = self.err.getvalue()
        self.assertIn("age failed with status 17", diagnostic)
        self.assertIn("treage: Temporary file cleanup failed", diagnostic)
        self.assertIn("plaintext", diagnostic)
        self.assertNotIn(IDENTITY.decode(), diagnostic)
        self.assertFalse(self.source.exists())
        remaining = Path(self.subprocess_run.call_args.kwargs["stdout"].name)
        self.assertEqual(remaining.read_bytes(), b"plaintext")

    def test_rename_failure_discards_temporary_plaintext(self) -> None:
        with patch("os.rename", side_effect=self.fail_rename_after_close) as rename:
            self.assert_failure("write")
        rename.assert_called_once()

    def test_conflicting_operations_are_usage_errors(self) -> None:
        for first, last in [("-d", "--encrypt"), ("-e", "--decrypt")]:
            with self.subTest(first=first):
                with self.assertRaises(SystemExit) as exit:
                    self.invoke([first, str(self.ciphertext.absolute()), last])
                self.assertEqual(exit.exception.code, 2)
        self.device.client.get_transport.assert_not_called()
        self.subprocess_run.assert_not_called()

    def test_existing_plaintext_or_link_prevents_device_access(self) -> None:
        self.source.write_bytes(b"original")
        args = ["-d", str(self.ciphertext)]
        self.assertNotEqual(self.invoke(args), 0)
        self.assertEqual(self.source.read_bytes(), b"original")
        self.source.unlink()
        self.source.symlink_to("missing")
        self.assertNotEqual(self.invoke(args), 0)
        self.assertEqual(self.source.readlink(), Path("missing"))
        self.device.client.get_transport.assert_not_called()
        self.subprocess_run.assert_not_called()

    def test_requires_usable_default_paths_and_regular_metadata(self) -> None:
        self.metadata.unlink()
        for name in ["backup", "backup.gpg", ".age", "..age", "...age"]:
            source = Path(name)
            source.touch()
            self.assertNotEqual(self.invoke(["-d", name]), 0)
            self.assertIn(".age", self.err.getvalue())
        args = ["-d", str(self.ciphertext)]
        self.assertNotEqual(self.invoke(args), 0)
        self.assertIn("metadata", self.err.getvalue())
        self.metadata.mkdir()
        self.assertNotEqual(self.invoke(args), 0)
        self.assertIn("metadata", self.err.getvalue())
        self.device.client.get_transport.assert_not_called()

    def test_refusal_or_disconnect_releases_the_session(self) -> None:
        for error, message in [
            (Cancelled, "cancel"),
            (KeyboardInterrupt, "cancel"),
            (DeviceError, "Trezor"),
            (OSError, "connection"),
            (EOFError, "connection"),
        ]:
            with self.subTest(error=error):
                self.device.misc.decrypt_keyvalue.side_effect = error(IDENTITY)
                self.assert_failure(message)
                session = self.device.client.get_default_session.return_value
                session.close.assert_called_once_with()
                self.device.client.get_client.return_value.__exit__.assert_called_once()
                self.device.reset_mock()
                self.subprocess_run.assert_not_called()

    def test_webusb_string_errno_is_not_exposed(self) -> None:
        self.device.client.get_client.side_effect = OSError(
            "Cannot open device", IDENTITY.decode()
        )
        self.assert_failure("connection")
        self.assertIn("I/O error", self.err.getvalue())
        self.assertNotIn("Cannot open device", self.err.getvalue())
        self.subprocess_run.assert_not_called()

    def test_webusb_disconnect_while_opening_hides_device_diagnostics(self) -> None:
        class USBError(Exception):
            pass

        class USBErrorNoDevice(USBError):
            pass

        with patch.dict("sys.modules", usb1=MagicMock(USBError=USBError)):
            self.device.client.get_client.side_effect = USBErrorNoDevice(IDENTITY)
            self.assert_failure("USB connection")
        self.device.client.get_default_session.assert_not_called()
        self.subprocess_run.assert_not_called()


class EncryptionTests(FileTests):
    def test_age_needs_an_explicit_trusted_directory_even_with_tools_on_path(
        self,
    ) -> None:
        os.environ["PATH"] = str(self.tools)
        for value in (None, "", "relative"):
            if value is None:
                os.environ.pop("TREAGE_AGE_DIR")
            else:
                os.environ["TREAGE_AGE_DIR"] = value
            self.assert_failure("TREAGE_AGE_DIR")
            self.assertIn("absolute directory", self.err.getvalue())
        self.subprocess_run.assert_not_called()
        self.device.client.get_client.assert_not_called()

    def test_incomplete_tool_directory_stops_before_key_generation(self) -> None:
        Path(self.age).unlink()
        self.assert_failure("TREAGE_AGE_DIR")
        self.subprocess_run.assert_not_called()

    def test_missing_destination_directory_named_like_a_tool(self) -> None:
        for tool, name in [("age", "x"), ("age-keygen", "y")]:
            args = ["-o", f"{tool}/x", "-m", name, str(self.source)]
            self.assertNotEqual(self.invoke(args), 0)
            self.assertIn("write", self.err.getvalue())
            self.assertNotIn("PATH", self.err.getvalue())
            self.assertEqual(list(Path(".").iterdir()), [self.source])

    def test_symlink_loop_in_destination_leaves_no_files(self) -> None:
        loop = Path("loop")
        loop.symlink_to(loop, target_is_directory=True)
        args = ["-m", "loop/metadata", str(self.source)]
        self.assertNotEqual(self.invoke(args), 0)
        self.assertCountEqual(Path(".").iterdir(), [self.source, loop])
        self.assertEqual(self.source.read_bytes(), b"source")

    def test_rejects_directory_syntax_for_inputs(self) -> None:
        for name in [".", f"{self.source}/"]:
            with self.assertRaises(SystemExit) as exit:
                self.invoke(["--", name])
            self.assertEqual(exit.exception.code, 2)
            self.assertIn("file", self.err.getvalue())
        self.subprocess_run.assert_not_called()

    def test_custom_destinations_cannot_replace_the_source_or_a_link(self) -> None:
        link = Path("occupied")
        link.symlink_to("missing")
        for path in (self.source, link):
            for flag in ("--output", "--metadata"):
                args = [flag, str(path.absolute()), str(self.source)]
                self.assertNotEqual(self.invoke(args), 0)
                self.assertIn("exists", self.err.getvalue())
                self.assertEqual(self.source.read_bytes(), b"source")
                self.assertEqual(link.readlink(), Path("missing"))
        self.subprocess_run.assert_not_called()

    def test_rejects_directory_syntax_for_new_files(self) -> None:
        for flag in ["-o", "-m"]:
            for name in [".", "..", "missing/"]:
                with self.subTest(flag=flag, name=name):
                    args = [flag, name, str(self.source)]
                    with self.assertRaises(SystemExit) as exit:
                        self.invoke(args)
                    self.assertEqual(exit.exception.code, 2)
                    self.assertIn("file", self.err.getvalue())
                    self.assertFalse(Path("missing").exists())
        self.subprocess_run.assert_not_called()

    def test_rolls_back_across_directories_when_metadata_publication_fails(
        self,
    ) -> None:
        data = Path("data")
        data.mkdir()
        keys = Path("keys")
        keys.mkdir()
        rename = os.rename

        def fail(temp: str, destination: Path) -> None:
            if destination == keys / "-metadata":
                raise OSError(errno.ENOSPC, "full")
            rename(temp, destination)

        args = [
            "-o",
            "data/archive",
            str(self.source.absolute()),
            "--metadata",
            "keys/-metadata",
        ]
        with patch("os.rename", side_effect=fail):
            self.assertNotEqual(self.invoke(args), 0)
        self.assertIn("write", self.err.getvalue())
        self.assertEqual(list(data.iterdir()), [])
        self.assertEqual(list(keys.iterdir()), [])
        self.assertEqual(self.source.read_bytes(), b"source")

        self.assertEqual(self.invoke(args), 0)
        self.assertEqual((data / "archive").read_bytes(), b"ciphertext")
        self.assertEqual(
            json.loads((keys / "-metadata").read_bytes())["label"],
            "Treage: private key for backup.zip",
        )

    def test_rejects_aliased_destinations_before_generating_a_key(self) -> None:
        Path("data").mkdir()
        Path("alias").symlink_to("data", target_is_directory=True)
        for metadata in [
            "data/result",
            "alias/result",
            "data/../data/result",
            "data/RESULT",
        ]:
            with self.subTest(metadata=metadata):
                args = ["-o", "data/result", "-m", metadata, str(self.source)]
                self.assertNotEqual(self.invoke(args), 0)
                self.assertIn("different", self.err.getvalue())
                self.assertFalse(Path("data/result").exists())
        self.subprocess_run.assert_not_called()
        self.assertEqual(self.source.read_bytes(), b"source")

    def test_rejects_unicode_aliases_before_generating_a_key(self) -> None:
        for first, second in [
            ("café", "cafe\u0301"),
            ("α\u0345\u0301", "α\u0301\u0345"),
        ]:
            with self.subTest(first=first, second=second):
                args = ["-o", first, "-m", second, str(self.source)]
                self.assertNotEqual(self.invoke(args), 0)
                self.assertIn("different", self.err.getvalue())
        self.subprocess_run.assert_not_called()

    def test_metadata_can_be_stored_separately(self) -> None:
        directory = Path("keys")
        directory.mkdir()
        metadata = directory / "new file"
        args = [str(self.source.absolute()), "-m", str(metadata)]
        self.assertEqual(self.invoke(args), 0)
        self.assertEqual(self.ciphertext.read_bytes(), b"ciphertext")
        self.assertEqual(
            json.loads(metadata.read_bytes())["label"],
            "Treage: private key for backup.zip",
        )
        self.assertFalse(self.metadata.exists())

    def test_custom_ciphertext_sets_the_default_metadata_path(self) -> None:
        directory = Path("backup folder")
        directory.mkdir()
        for name, metadata_name in [
            ("copy.age.age", "copy.age.treage"),
            ("copy.bin", "copy.bin.treage"),
        ]:
            ciphertext = directory / name
            metadata = directory / metadata_name
            args = ["--output", str(ciphertext), str(self.source)]
            self.assertEqual(self.invoke(args), 0)
            self.assertEqual(ciphertext.read_bytes(), b"ciphertext")
            document = json.loads(metadata.read_bytes())
            self.assertEqual(document["label"], "Treage: private key for backup.zip")
        self.assertCountEqual(Path(".").iterdir(), [self.source, directory])

    def process(
        self, args: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        if args[0] == self.keygen:
            self.assertEqual(args, [self.keygen, "-pq"])
            self.assertEqual(kwargs["stdout"], subprocess.PIPE)
            return subprocess.CompletedProcess(args, 0, stdout=self.key)
        if self.fail_age:
            kwargs["stdout"].write(b"partial")
            raise subprocess.CalledProcessError(1, args, stderr=IDENTITY)
        self.assertEqual(args, [self.age, "-e", "-i", "-", str(self.source.absolute())])
        self.assertEqual(kwargs["input"], self.expected_key + b"\n")
        kwargs["stdout"].write(b"ciphertext")
        return subprocess.CompletedProcess(args, 0)

    def test_encrypts_for_a_hybrid_identity_and_records_the_recovery_parameters(
        self,
    ) -> None:
        self.assertEqual(self.invoke([str(self.source)]), 0)
        self.assertEqual(self.source.read_bytes(), b"source")
        self.assertEqual(self.ciphertext.read_bytes(), b"ciphertext")
        metadata = self.metadata.read_text(encoding="utf-8")
        self.assertIn('\n  "label": "Treage: private key for backup.zip"', metadata)
        document = json.loads(metadata)
        document.pop("recovery")
        self.assertEqual(
            document,
            {
                "version": 1,
                "derivationPath": "m/10011'/0'",
                "label": "Treage: private key for backup.zip",
                "encryptedPrivateKey": "ba" * 80,
                "prompt": "decrypt",
            },
        )
        self.device.tools.parse_path.assert_called_once_with("m/10011'/0'")
        session = self.device.client.get_default_session.return_value
        self.device.misc.encrypt_keyvalue.assert_called_once_with(
            session,
            self.device.tools.parse_path.return_value,
            "Treage: private key for backup.zip",
            IDENTITY + b"\x03\x03\x03",
            ask_on_encrypt=False,
            ask_on_decrypt=True,
        )
        session.close.assert_called_once_with()

    def test_writes_short_recovery_instructions_for_the_file_pair(self) -> None:
        self.assertEqual(self.invoke([str(self.source)]), 0)
        lines = json.loads(self.metadata.read_bytes())["recovery"]
        self.assertIsInstance(lines, list)
        self.assertLessEqual(len(lines), 10)
        self.assertTrue(
            all(isinstance(line, str) and len(line) <= 88 for line in lines)
        )
        instructions = " ".join(lines).translate(str.maketrans("", "", "'\"`"))
        for text in (
            ".treage",
            ".age",
            "wallet",
            "passphrase",
            "trezorctl crypto decrypt-keyvalue",
            "derivationPath as --address",
            "prompt as --prompt",
            "label as KEY",
            "encryptedPrivateKey as VALUE",
            "PKCS#7",
            "age-keygen -y",
            "age -d -i -",
        ):
            self.assertIn(text, instructions)
        self.assertNotIn(IDENTITY.decode(), instructions)

    def test_preserves_spaces_unicode_and_a_leading_hyphen(self) -> None:
        self.source = self.source.rename("-My café.zip")
        self.assertEqual(self.invoke(["--", self.source.name]), 0)
        self.assertEqual(Path("-My café.zip.age").read_bytes(), b"ciphertext")
        text = Path("-My café.zip.treage").read_text(encoding="utf-8")
        self.assertIn('"label": "Treage: private key for -My café.zip"', text)
        self.assertNotIn(self.source.name, "\n".join(json.loads(text)["recovery"]))

    def test_requires_one_native_hybrid_identity(self) -> None:
        for key in [
            b"",
            b"# only",
            IDENTITY[:-1],
            IDENTITY + b"Q",
            IDENTITY + b"\n" + IDENTITY,
            b"AGE-SECRET-KEY-1" + b"X" * 58,
            b"AGE-PLUGIN-FAKE-1" + b"C" * 60,
            IDENTITY[:-1] + b"B",
            IDENTITY[:-1] + b"\xff",
        ]:
            with self.subTest(key=key):
                self.key = key
                self.assert_failure("age-keygen")
                self.device.client.get_transport.assert_not_called()

    def test_each_explicit_encryption_uses_a_fresh_key_only_in_the_pipe(self) -> None:
        filename = str(self.source.absolute())
        for args, key in [
            (["-e", filename], IDENTITY),
            ([filename, "--encrypt"], b"AGE-SECRET-KEY-PQ-1" + b"U" * 58),
        ]:
            self.expected_key = self.key = key
            self.assertEqual(self.invoke(args), 0)
            self.assertEqual(
                self.device.misc.encrypt_keyvalue.call_args.args[3], key + b"\x03" * 3
            )
            for call in self.subprocess_run.call_args_list:
                self.assertNotIn(key.decode(), str(call.args))
                self.assertNotIn(key.decode(), str(call.kwargs.get("env")))
                self.assertEqual(call.kwargs["stderr"], subprocess.DEVNULL)
            self.assertNotIn(key.decode(), self.err.getvalue() + self.out.getvalue())
            for path in (self.metadata, self.ciphertext):
                self.assertNotIn(key, path.read_bytes())
                path.unlink()
        self.assertEqual(self.subprocess_run.call_count, 4)

    def assert_failure(self, message: str) -> None:
        self.assertNotEqual(self.invoke([str(self.source)]), 0)
        self.assertIn(message, self.err.getvalue())
        self.assertNotIn(IDENTITY.decode(), self.err.getvalue() + self.out.getvalue())
        self.assertEqual(self.source.read_bytes(), b"source")
        self.assertEqual(list(Path.cwd().iterdir()), [self.source.absolute()])

    def test_missing_and_non_regular_inputs_are_rejected_before_encryption(
        self,
    ) -> None:
        Path("directory").mkdir()
        for name in ["missing", "directory"]:
            self.assertNotEqual(self.invoke([name]), 0)
            self.assertIn("regular file", self.err.getvalue())
        self.subprocess_run.assert_not_called()

    def test_refuses_occupied_destinations_including_dangling_links(self) -> None:
        for path in (self.ciphertext, self.metadata):
            for link in (True, False):
                if link:
                    path.symlink_to("missing")
                else:
                    path.write_bytes(b"existing")
                self.assertNotEqual(self.invoke([str(self.source)]), 0)
                self.assertIn(path.name, self.err.getvalue())
                if link:
                    self.assertEqual(path.readlink(), Path("missing"))
                else:
                    self.assertEqual(path.read_bytes(), b"existing")
                path.unlink()
        self.subprocess_run.assert_not_called()
        self.assertEqual(self.source.read_bytes(), b"source")

    def test_unreadable_destination_status_prevents_encryption(self) -> None:
        with patch.object(
            Path, "lstat", side_effect=PermissionError(errno.EACCES, "denied")
        ):
            self.assert_failure("permissions")
        self.subprocess_run.assert_not_called()

    def test_reports_missing_dependencies(self) -> None:
        def missing(
            args: list[str], **kwargs: Any
        ) -> subprocess.CompletedProcess[bytes]:
            if args[0] == tool:
                raise FileNotFoundError(errno.ENOENT, "missing", tool)
            return self.process(args, **kwargs)

        self.subprocess_run.side_effect = missing
        for tool in (self.keygen, self.age):
            with self.subTest(tool=tool):
                self.assert_failure("TREAGE_AGE_DIR")
        self.subprocess_run.side_effect = self.process
        with patch.dict("sys.modules", trezorlib=None):
            self.assert_failure("trezor")

    def test_failed_commands_discard_partial_results_and_hide_diagnostics(self) -> None:
        self.subprocess_run.side_effect = subprocess.CalledProcessError(
            17, [self.keygen, "-pq"], stderr=IDENTITY
        )
        self.assert_failure("age-keygen")
        self.assertIn("status 17", self.err.getvalue())
        self.device.client.get_transport.assert_not_called()
        self.subprocess_run.side_effect = self.process
        self.fail_age = True
        self.assert_failure("age")
        self.device.client.get_default_session.return_value.close.assert_called_once_with()

    def test_trezor_failure_or_cancellation_releases_the_session(self) -> None:
        for exc, message in [
            (Cancelled, "cancel"),
            (DeviceError, "Trezor"),
            (OSError, "Trezor"),
        ]:
            self.device.misc.encrypt_keyvalue.side_effect = exc(IDENTITY)
            self.assert_failure(message)
            self.device.client.get_default_session.return_value.close.assert_called_once_with()
            self.device.reset_mock()

    def test_rejects_incomplete_encrypted_private_key(self) -> None:
        self.device.misc.encrypt_keyvalue.return_value = b"X" * 79
        self.assert_failure("Trezor")

    def test_prompts_for_pin_and_confirms_host_passphrase(self) -> None:
        def unlock(*args: Any, **kwargs: Any) -> MagicMock:
            callbacks = self.device.client.AppManifest.call_args.kwargs
            self.assertEqual(callbacks["pin_callback"](object()), "123")
            self.assertEqual(kwargs["passphrase_callback"](), "wallet")
            return MagicMock()

        self.device.client.get_default_session.side_effect = unlock
        answers = ["cvb", "wallet", "wallet"]
        with patch("getpass.getpass", side_effect=answers) as prompt:
            self.assertEqual(self.invoke([str(self.source)]), 0)
        self.assertIn("PIN layout", self.err.getvalue())
        self.assertEqual(
            [call.args[0] for call in prompt.call_args_list],
            [
                "Please enter current PIN: ",
                "Passphrase required: ",
                "Confirm your passphrase: ",
            ],
        )
        self.metadata.unlink()
        self.ciphertext.unlink()
        with patch("getpass.getpass", side_effect=["123", "wallet", "wrong"]):
            self.assert_failure("match")

    def test_invalid_pin_positions_never_reach_the_device(self) -> None:
        def unlock(*args: Any, **kwargs: Any) -> None:
            callbacks = self.device.client.AppManifest.call_args.kwargs
            callbacks["pin_callback"](object())
            self.fail("Accepted invalid PIN positions")

        self.device.client.get_default_session.side_effect = unlock
        for entry in ("", "0", "1cv", "xyz"):
            with (
                self.subTest(entry=entry),
                patch("getpass.getpass", return_value=entry),
            ):
                self.assert_failure("PIN positions")
        self.device.misc.encrypt_keyvalue.assert_not_called()

    def test_no_fallback_when_hidden_input_is_unavailable(self) -> None:
        def insecure_input(prompt: str) -> str:
            warnings.warn("Cannot hide input", getpass.GetPassWarning)
            return ""

        def unlock(*args: Any, **kwargs: Any) -> MagicMock:
            kwargs["passphrase_callback"]()
            return MagicMock()

        self.device.client.get_default_session.side_effect = unlock
        with patch("getpass.getpass", side_effect=insecure_input):
            self.assert_failure("terminal")
        self.device.misc.encrypt_keyvalue.assert_not_called()

    def test_interruption_after_partial_output_preserves_the_original(self) -> None:
        def interrupted(
            args: list[str], **kwargs: Any
        ) -> subprocess.CompletedProcess[bytes]:
            if args[0] == self.age:
                kwargs["stdout"].write(b"partial")
                raise KeyboardInterrupt
            return self.process(args, **kwargs)

        self.subprocess_run.side_effect = interrupted
        self.assert_failure("cancel")

    def test_rollback_failure_preserves_the_publication_error(self) -> None:
        rename, unlink = os.rename, Path.unlink

        def fail(temp: str, destination: Path) -> None:
            if destination == self.metadata:
                raise OSError(errno.EIO, IDENTITY.decode())
            rename(temp, destination)

        def remove(path: Path, *, missing_ok: bool = False) -> None:
            if path == self.ciphertext:
                raise PermissionError(errno.EACCES, IDENTITY.decode())
            unlink(path, missing_ok=missing_ok)

        with patch("os.rename", side_effect=fail), patch.object(Path, "unlink", remove):
            self.assertNotEqual(self.invoke([str(self.source)]), 0)
        self.assertFalse(self.metadata.exists())
        self.assertEqual(self.ciphertext.read_bytes(), b"ciphertext")
        self.assertEqual(self.source.read_bytes(), b"source")
        self.assertIn(os.strerror(errno.EIO), self.err.getvalue())
        self.assertIn("treage: Cleanup incomplete.", self.err.getvalue())
        self.assertNotIn(IDENTITY.decode(), self.err.getvalue())

    def test_rollback_skips_destination_when_temporary_status_is_unknown(self) -> None:
        lstat, unlink = Path.lstat, Path.unlink
        attempted = []

        def check(path: Path) -> os.stat_result:
            if path not in (self.ciphertext, self.metadata):
                raise PermissionError(errno.EACCES, IDENTITY.decode())
            return lstat(path)

        def remove(path: Path, *, missing_ok: bool = False) -> None:
            attempted.append(path)
            unlink(path, missing_ok=missing_ok)

        with (
            patch("os.rename", side_effect=OSError(errno.EIO, "write failed")),
            patch.object(Path, "lstat", check),
            patch.object(Path, "unlink", remove),
        ):
            self.assert_failure("Cleanup incomplete")
        self.assertNotIn(self.ciphertext, attempted)
        self.assertNotIn(self.metadata, attempted)

    def test_interrupt_after_either_rename_rolls_back_the_pair(self) -> None:
        rename = os.rename

        def interrupt(temp: str, destination: Path) -> None:
            rename(temp, destination)
            if destination == interrupted:
                raise KeyboardInterrupt

        for interrupted in (self.ciphertext, self.metadata):
            with (
                self.subTest(path=interrupted),
                patch("os.rename", side_effect=interrupt),
            ):
                self.assert_failure("cancel")

    def test_device_debug_logging_cannot_dump_private_keys(self) -> None:
        def log_message(*args: Any, **kwargs: Any) -> bytes:
            logging.getLogger("trezorlib.protocol_v1").log(
                5, "encoded %s", args[3].hex()
            )
            return b"X" * 80

        self.device.misc.encrypt_keyvalue.side_effect = log_message
        level = logging.root.manager.disable
        with self.assertNoLogs("trezorlib", level=5):
            self.assertEqual(self.invoke([str(self.source)]), 0)
        self.assertEqual(logging.root.manager.disable, level)

    def test_old_trezorlib_needs_an_upgrade(self) -> None:
        del self.device.client.get_client
        self.assert_failure("trezor")

    def test_device_echo_does_not_expose_the_identity_in_metadata(self) -> None:
        self.device.misc.encrypt_keyvalue.return_value = IDENTITY + b"\x03" * 3
        self.assert_failure("Trezor")

    def test_delayed_write_failure_prevents_publication(self) -> None:
        error = OSError(errno.ENOSPC, IDENTITY.decode(), "hidden.filename")
        with patch("os.fsync", side_effect=error):
            self.assert_failure("write")
        self.assertIn(os.strerror(errno.ENOSPC), self.err.getvalue())
        self.assertNotIn("hidden.filename", self.err.getvalue())
