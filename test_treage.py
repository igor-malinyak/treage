import errno
import getpass
import io
import json
import logging
import os
import subprocess
import unittest
import warnings
from contextlib import chdir, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest.mock import MagicMock, patch

import treage


class CommandTests(unittest.TestCase):
    def test_help_and_version_need_no_dependencies(self) -> None:
        with patch.dict("sys.modules", trezorlib=None), patch("subprocess.run") as run:
            for flag, text in [("--help", "--encrypt"), ("--version", "treage")]:
                with (
                    redirect_stdout(io.StringIO()) as out,
                    self.assertRaises(SystemExit) as exit,
                ):
                    treage.main([flag])
                self.assertEqual(exit.exception.code, 0)
                self.assertIn(text, out.getvalue())
            run.assert_not_called()


IDENTITY = b"AGE-SECRET-KEY-PQ-1" + b"Q" * 58


class DeviceError(Exception):
    pass


class Cancelled(DeviceError):
    pass


class EncryptionTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(chdir(directory))
        self.source = Path("-My архив.zip")
        self.source.write_bytes(b"source")
        self.ciphertext = Path("-My архив.zip.age")
        self.metadata = Path("-My архив.zip.treage")
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))
        self.device = MagicMock()
        self.device.exceptions.TrezorException = DeviceError
        self.device.exceptions.Cancelled = Cancelled
        self.device.misc.encrypt_keyvalue.return_value = b"\xba" * 80
        self.enterContext(patch.dict("sys.modules", trezorlib=self.device))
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

    def process(
        self, args: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        if args[0] == "age-keygen":
            self.assertEqual(args, ["age-keygen", "-pq"])
            self.assertEqual(kwargs["stdout"], subprocess.PIPE)
            return subprocess.CompletedProcess(args, 0, stdout=self.key)
        if self.fail_age:
            kwargs["stdout"].write(b"partial")
            raise subprocess.CalledProcessError(1, args, stderr=IDENTITY)
        self.assertEqual(args, ["age", "-e", "-i", "-", str(self.source.absolute())])
        self.assertEqual(kwargs["input"], self.expected_key + b"\n")
        kwargs["stdout"].write(b"ciphertext")
        return subprocess.CompletedProcess(args, 0)

    def test_encrypts_for_a_hybrid_identity_and_records_the_recovery_parameters(
        self,
    ) -> None:
        self.assertEqual(self.invoke(["--", str(self.source)]), 0)
        self.assertEqual(self.source.read_bytes(), b"source")
        self.assertEqual(self.ciphertext.read_bytes(), b"ciphertext")
        metadata = self.metadata.read_text(encoding="utf-8")
        self.assertIn('\n  "label": "Treage: -My архив.zip"', metadata)
        self.assertEqual(
            json.loads(metadata),
            {
                "version": 1,
                "derivationPath": "m/10011'/0'",
                "label": "Treage: -My архив.zip",
                "encryptedPrivateKey": "ba" * 80,
                "prompt": "decrypt",
            },
        )
        self.device.tools.parse_path.assert_called_once_with("m/10011'/0'")
        session = self.device.client.get_default_session.return_value
        self.device.misc.encrypt_keyvalue.assert_called_once_with(
            session,
            self.device.tools.parse_path.return_value,
            "Treage: -My архив.zip",
            IDENTITY + b"\x03\x03\x03",
            ask_on_encrypt=False,
            ask_on_decrypt=True,
        )
        session.close.assert_called_once_with()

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
                self.device.client.get_default_client.assert_not_called()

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
        self.assertNotEqual(self.invoke(["--", str(self.source)]), 0)
        self.assertIn(message, self.err.getvalue())
        self.assertNotIn(IDENTITY.decode(), self.err.getvalue() + self.out.getvalue())
        self.assertEqual(self.source.read_bytes(), b"source")
        self.assertEqual(list(Path.cwd().iterdir()), [self.source.absolute()])

    def test_missing_and_non_regular_inputs_are_rejected_before_encryption(
        self,
    ) -> None:
        for name in ["missing", "."]:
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
                self.assertNotEqual(self.invoke(["--", str(self.source)]), 0)
                self.assertIn(path.name, self.err.getvalue())
                if link:
                    self.assertEqual(path.readlink(), Path("missing"))
                else:
                    self.assertEqual(path.read_bytes(), b"existing")
                path.unlink()
        self.subprocess_run.assert_not_called()
        self.assertEqual(self.source.read_bytes(), b"source")

    def test_reports_missing_dependencies(self) -> None:
        for tool in ("age-keygen", "age"):
            self.subprocess_run.side_effect = FileNotFoundError(2, "missing", tool)
            self.assert_failure(tool)
        self.subprocess_run.side_effect = self.process
        with patch.dict("sys.modules", trezorlib=None):
            self.assert_failure("trezor")

    def test_failed_commands_discard_partial_results_and_hide_diagnostics(self) -> None:
        self.subprocess_run.side_effect = subprocess.CalledProcessError(
            17, ["age-keygen", "-pq"], stderr=IDENTITY
        )
        self.assert_failure("age-keygen")
        self.assertIn("status 17", self.err.getvalue())
        self.subprocess_run.side_effect = self.process
        self.fail_age = True
        self.assert_failure("age")
        self.device.client.get_default_client.assert_not_called()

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
            pin = self.device.client.get_default_client.call_args.kwargs["pin_callback"]
            self.assertEqual(pin(object()), "123")
            self.assertEqual(kwargs["passphrase_callback"](), "wallet")
            return MagicMock()

        self.device.client.get_default_session.side_effect = unlock
        with patch("getpass.getpass", side_effect=["123", "wallet", "wallet"]):
            self.assertEqual(self.invoke(["--", str(self.source)]), 0)
        with patch("getpass.getpass", side_effect=["123", "wallet", "wrong"]):
            self.metadata.unlink()
            self.ciphertext.unlink()
            self.assert_failure("match")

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
            if args[0] == "age":
                kwargs["stdout"].write(b"partial")
                raise KeyboardInterrupt
            return self.process(args, **kwargs)

        self.subprocess_run.side_effect = interrupted
        self.assert_failure("cancel")

    def test_collision_during_publication_rolls_back_only_our_output(self) -> None:
        link = os.link

        def collide(temp: str, destination: Path) -> None:
            if destination == self.metadata:
                self.metadata.write_bytes(b"other")
            link(temp, destination)

        with patch("os.link", side_effect=collide):
            self.assertNotEqual(self.invoke(["--", str(self.source)]), 0)
        self.assertFalse(self.ciphertext.exists())
        self.assertEqual(self.source.read_bytes(), b"source")
        self.assertEqual(self.metadata.read_bytes(), b"other")
        self.assertIn("exists", self.err.getvalue())

    def test_replacement_by_someone_else_survives_a_failed_publication(self) -> None:
        link = os.link

        def replace(temp: str, destination: Path) -> None:
            if destination == self.metadata:
                self.ciphertext.unlink()
                self.ciphertext.write_bytes(b"replacement")
                raise OSError("write failed")
            link(temp, destination)

        with patch("os.link", side_effect=replace):
            self.assertNotEqual(self.invoke(["--", str(self.source)]), 0)
        self.assertEqual(self.ciphertext.read_bytes(), b"replacement")
        self.assertFalse(self.metadata.exists())
        self.assertIn("write", self.err.getvalue())

    def test_interrupt_during_publication_removes_links_even_if_the_call_never_returns(
        self,
    ) -> None:
        link = os.link

        def interrupt(temp: str, destination: Path) -> None:
            link(temp, destination)
            raise KeyboardInterrupt

        with patch("os.link", side_effect=interrupt):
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
            self.assertEqual(self.invoke(["--", str(self.source)]), 0)
        self.assertEqual(logging.root.manager.disable, level)

    def test_old_trezorlib_needs_an_upgrade(self) -> None:
        del self.device.client.get_default_session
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

    def test_replaced_temporary_file_is_neither_published_nor_deleted(self) -> None:
        def replace_during_device_request(*args: Any, **kwargs: Any) -> bytes:
            temporary = Path(self.subprocess_run.call_args.kwargs["stdout"].name)
            temporary.unlink()
            temporary.write_bytes(b"replacement")
            return b"X" * 80

        self.device.misc.encrypt_keyvalue.side_effect = replace_during_device_request
        self.assertNotEqual(self.invoke(["--", str(self.source)]), 0)
        self.assertFalse(self.ciphertext.exists())
        self.assertFalse(self.metadata.exists())
        self.assertEqual(self.source.read_bytes(), b"source")
        self.assertEqual(
            [p.read_bytes() for p in Path(".").iterdir() if p != self.source],
            [b"replacement"],
        )

    def test_detects_a_changed_destination_before_reporting_success(self) -> None:
        link = os.link

        def replace(temp: str, destination: Path) -> None:
            link(temp, destination)
            if destination == self.metadata:
                self.ciphertext.unlink()
                self.ciphertext.write_bytes(b"replacement")

        with patch("os.link", side_effect=replace):
            self.assertNotEqual(self.invoke(["--", str(self.source)]), 0)
        self.assertEqual(self.ciphertext.read_bytes(), b"replacement")
        self.assertFalse(self.metadata.exists())
