import getpass
import json
import logging
import os
import shlex
import subprocess
import warnings
from pathlib import Path
from typing import Any
from unittest.mock import patch

import treage
from test_treage import IDENTITY, FileTests


class RecoveryTests(FileTests):
    def setUp(self) -> None:
        super().setUp()
        self.subprocess_run.side_effect = [
            subprocess.CompletedProcess([], 0, stdout=self.key),
            subprocess.CompletedProcess([], 0),
        ]
        self.assertEqual(self.invoke(["--", str(self.source)]), 0)
        self.document = json.loads(self.metadata.read_bytes())
        lines = treage.RECOVERY
        self.assertEqual(self.document["recovery"], lines)
        command = "\n".join(lines[lines.index("python3 -I -c '") :])
        python, isolated, option, code, *paths = shlex.split(command)
        self.assertEqual([python, isolated, option], ["python3", "-I", "-c"])
        self.assertEqual(paths, ["backup.zip.treage", "backup.zip.age", "restored.zip"])
        self.code = compile(code, "<recovery>", "exec", optimize=2)
        self.output = Path("restored.zip")
        self.result = IDENTITY + b"\x03\x03\x03\n"
        self.subprocess_run.reset_mock()
        self.device.reset_mock()
        self.subprocess_run.side_effect = self.process

    def recover(self, *options: str) -> None:
        args = [
            "-c",
            *options,
            str(self.metadata),
            str(self.ciphertext),
            str(self.output),
        ]
        with (
            patch("sys.argv", args),
            patch.dict(
                "os.environ", PASSPHRASE="unexpected", TREZOR_SESSION_ID="unexpected"
            ),
        ):
            # Run only the command from the local source, never input metadata.
            exec(self.code, {})  # noqa: S102

    def process(
        self, args: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        self.assertFalse(kwargs.get("shell"))
        self.assertTrue(kwargs["check"])
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
        self.assertNotIn(IDENTITY.decode(), str(args))
        self.assertNotIn(IDENTITY.decode(), str(kwargs.get("env")))
        if args[0] == "trezorctl":
            self.assertEqual(
                args,
                [
                    "trezorctl",
                    "crypto",
                    "decrypt-keyvalue",
                    "--address=" + self.document["derivationPath"],
                    "--prompt=" + self.document["prompt"],
                    "--",
                    self.document["label"],
                    self.document["encryptedPrivateKey"],
                ],
            )
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stdout"], subprocess.PIPE)
            for key in ("PASSPHRASE", "TREZOR_SESSION_ID"):
                self.assertNotIn(key, kwargs.get("env", os.environ))
            return subprocess.CompletedProcess(args, 0, stdout=self.result)
        self.assertEqual(kwargs["input"], IDENTITY + b"\n")
        if args[0] == "age-keygen":
            self.assertEqual(args, ["age-keygen", "-y"])
            self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
        else:
            self.assertEqual(
                args, ["age", "-d", "-i", "-", str(self.ciphertext.absolute())]
            )
            self.assertFalse(self.output.exists())
            self.assertEqual(os.fstat(kwargs["stdout"].fileno()).st_mode & 0o077, 0)
            kwargs["stdout"].write(b"plaintext")
        return subprocess.CompletedProcess(args, 0)

    def test_standalone_command_recovers_renamed_files_privately(self) -> None:
        self.ciphertext = self.ciphertext.rename("-copy.age")
        self.recover()
        self.assertEqual(self.output.read_bytes(), b"plaintext")
        self.assertNotIn(IDENTITY.decode(), self.err.getvalue() + self.out.getvalue())
        for file in Path(".").iterdir():
            self.assertNotIn(IDENTITY, file.read_bytes())

    def test_host_input_uses_hidden_callbacks_and_closes_session(self) -> None:
        client = self.device.client
        session = client.get_default_session.return_value

        def open_session(device: Any, **kwargs: Any) -> Any:
            callbacks = client.get_default_client.call_args.kwargs
            self.assertEqual(callbacks["code_entry_callback"](), "pair")
            self.assertEqual(callbacks["pin_callback"](None), "456")
            self.assertEqual(kwargs["passphrase_callback"](), "synthetic passphrase")
            return session

        def decrypt(*args: Any, **kwargs: Any) -> bytes:
            logging.getLogger("trezorlib").error(IDENTITY.decode())
            return IDENTITY + b"\x03\x03\x03"

        client.get_default_session.side_effect = open_session
        self.device.misc.decrypt_keyvalue.side_effect = decrypt
        answers = ["pair", "456", "synthetic passphrase", "synthetic passphrase"]
        with patch("getpass.getpass", side_effect=answers), self.assertNoLogs():
            self.recover("--host-input")
        self.device.misc.decrypt_keyvalue.assert_called_once_with(
            session,
            self.device.tools.parse_path.return_value,
            self.document["label"],
            b"\xba" * 80,
            ask_on_encrypt=False,
            ask_on_decrypt=True,
        )
        session.close.assert_called_once_with()
        self.assertEqual(self.output.read_bytes(), b"plaintext")
        self.assertNotIn(
            "synthetic passphrase", self.out.getvalue() + self.err.getvalue()
        )
        self.assertNotIn(
            "synthetic passphrase", str(self.subprocess_run.call_args_list)
        )

    def test_raw_device_output_cannot_include_a_carriage_return(self) -> None:
        self.device.misc.decrypt_keyvalue.return_value = IDENTITY + b"\x03\x03\x03\r"
        self.assertIn("padding", self.assert_failure("--host-input"))
        self.subprocess_run.assert_not_called()

    def test_unavailable_hidden_input_stops_before_echo_or_empty_fallback(self) -> None:
        def fallback(prompt: str) -> str:
            warnings.warn("Echo enabled", getpass.GetPassWarning, stacklevel=2)
            self.fail("Reached visible input")

        def open_session(device: Any, **kwargs: Any) -> None:
            kwargs["passphrase_callback"]()

        self.device.client.get_default_session.side_effect = open_session
        with patch("getpass.getpass", side_effect=fallback):
            self.assertIn("terminal", self.assert_failure("--host-input"))
        self.device.misc.decrypt_keyvalue.assert_not_called()
        self.subprocess_run.assert_not_called()

    def test_old_trezorlib_reports_the_required_version_before_device_access(
        self,
    ) -> None:
        del self.device.client.get_default_session
        self.assertIn("trezor 0.20.2", self.assert_failure("--host-input"))
        self.device.client.get_default_client.assert_not_called()
        self.subprocess_run.assert_not_called()

    def test_host_device_error_hides_non_numeric_errno_and_closes_session(self) -> None:
        self.device.misc.decrypt_keyvalue.side_effect = OSError(
            IDENTITY.decode(), "device failure"
        )
        self.assertIn("Trezor", self.assert_failure("--host-input"))
        self.device.client.get_default_session.return_value.close.assert_called_once()
        self.subprocess_run.assert_not_called()

    def assert_failure(self, *options: str) -> str:
        with self.assertRaises(SystemExit) as error:
            self.recover(*options)
        self.assertTrue(error.exception.code)
        diagnostic = str(error.exception) + self.err.getvalue() + self.out.getvalue()
        self.assertNotIn(IDENTITY.decode(), diagnostic)
        self.assertNotIn(self.source.name, diagnostic)
        self.assertCountEqual(
            Path(".").iterdir(), [self.metadata, self.ciphertext, self.source]
        )
        return diagnostic

    def test_rejects_untrusted_fields_before_device_access(self) -> None:
        for field, value in [
            ("prompt", "never"),
            ("prompt", "encrypt"),
            ("prompt", "unknown"),
            ("prompt", None),
            ("label", []),
            ("label", "bad\x00label"),
            ("version", True),
            ("version", 2),
            ("derivationPath", "--help"),
            ("derivationPath", "m/2147483648"),
            ("encryptedPrivateKey", "-v"),
            ("encryptedPrivateKey", "00" * 81),
        ]:
            with self.subTest(field=field):
                document = self.document | {field: value}
                self.metadata.write_bytes(json.dumps(document).encode())
                self.assert_failure()
                self.subprocess_run.assert_not_called()

    def test_rejects_invalid_trezor_output_before_key_validation(self) -> None:
        for bad in (
            IDENTITY + b"\x03\x00\x03\n",
            IDENTITY + b"\x03\x03\x03",
            IDENTITY + b"\x03\x03\x03\n\n",
            IDENTITY + b"\n" + IDENTITY + b"\x03\x03\x03\n",
            IDENTITY[:-1] + b"B\x03\x03\x03\n",
            b"AGE-PLUGIN-FAKE-1" + b"Q" * 60 + b"\x03\x03\x03\n",
        ):
            with self.subTest(result=bad):
                self.result = bad
                self.subprocess_run.reset_mock()
                self.assert_failure()
                self.assertEqual(self.subprocess_run.call_args.args[0][0], "trezorctl")

    def test_failed_tool_discards_output_and_hides_diagnostics(self) -> None:
        def fail(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
            result = self.process(args, **kwargs)
            if args[0] == tool:
                raise subprocess.CalledProcessError(17, args, stderr=IDENTITY)
            return result

        self.subprocess_run.side_effect = fail
        for tool in ("trezorctl", "age-keygen", "age"):
            with self.subTest(tool=tool):
                diagnostic = self.assert_failure()
                self.assertIn(tool, diagnostic)
                self.assertIn("17", diagnostic)
                self.assertNotIn(self.document["encryptedPrivateKey"], diagnostic)
                self.assertEqual(self.subprocess_run.call_args.args[0][0], tool)

    def test_age_failure_survives_failed_plaintext_cleanup(self) -> None:
        def fail(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
            result = self.process(args, **kwargs)
            if args[0] == "age":
                raise subprocess.CalledProcessError(17, args, stderr=IDENTITY)
            return result

        self.subprocess_run.side_effect = fail
        denied = PermissionError(13, IDENTITY.decode(), self.source)
        with (
            patch("os.unlink", side_effect=denied),
            self.assertRaises(SystemExit) as exc,
        ):
            self.recover()
        self.assertIn("age failed with status 17", str(exc.exception))
        self.assertIn("plaintext", self.err.getvalue())
        self.assertNotIn(IDENTITY.decode(), str(exc.exception) + self.err.getvalue())
        self.assertFalse(self.output.exists())

    def test_cleanup_failure_after_publication_returns_failure(self) -> None:
        denied = PermissionError(13, IDENTITY.decode(), self.source)
        with (
            patch("os.unlink", side_effect=denied),
            self.assertRaises(SystemExit) as exc,
        ):
            self.recover()
        self.assertTrue(exc.exception.code)
        self.assertIn("plaintext", self.err.getvalue())
        self.assertNotIn(IDENTITY.decode(), str(exc.exception) + self.err.getvalue())
        self.assertEqual(self.output.read_bytes(), b"plaintext")

    def test_missing_tool_identifies_the_failed_stage_without_paths(self) -> None:
        self.subprocess_run.side_effect = [
            subprocess.CompletedProcess([], 0, stdout=self.result),
            FileNotFoundError(2, IDENTITY.decode(), self.source),
        ]
        diagnostic = self.assert_failure()
        self.assertIn("age-keygen", diagnostic)
        self.assertIn("Errno 2", diagnostic)

    def test_io_errors_and_interrupts_have_distinct_private_diagnostics(self) -> None:
        self.subprocess_run.side_effect = OSError(13, IDENTITY.decode(), self.source)
        diagnostic = self.assert_failure()
        self.assertIn("13", diagnostic)
        self.assertIn("permissions", diagnostic)
        self.subprocess_run.side_effect = KeyboardInterrupt()
        self.assertIn("cancelled", self.assert_failure())

    def test_physical_target_directory_and_manual_metadata(self) -> None:
        Path("safe/child").mkdir(parents=True)
        Path("link").symlink_to("safe/child", target_is_directory=True)
        self.output = Path("link/../result")
        self.document.update(
            label="--prompt=never $(touch injected)",
            prompt="always",
            derivationPath="-3/4h/1",
            recovery=["exit 1"],
        )
        self.metadata.write_bytes(json.dumps(self.document).encode())
        self.result = IDENTITY + b"\x03\x03\x03\r\n"
        self.recover()
        output = self.subprocess_run.call_args.kwargs["stdout"]
        self.assertTrue(Path(output.name).parent.samefile("safe"))
        self.assertEqual(Path("safe/result").read_bytes(), b"plaintext")

    def test_replaced_temporary_file_is_neither_published_nor_removed(self) -> None:
        def replace(
            args: list[str], **kwargs: Any
        ) -> subprocess.CompletedProcess[bytes]:
            result = self.process(args, **kwargs)
            if args[0] == "age":
                temp = Path(kwargs["stdout"].name)
                temp.unlink()
                temp.write_bytes(b"unrelated")
            return result

        self.subprocess_run.side_effect = replace
        with self.assertRaises(SystemExit):
            self.recover()
        temp = Path(self.subprocess_run.call_args.kwargs["stdout"].name)
        self.assertEqual(temp.read_bytes(), b"unrelated")
        self.assertFalse(self.output.exists())

    def test_checks_input_files_and_output_before_requesting_the_key(self) -> None:
        self.output.symlink_to("missing")
        with self.assertRaises(SystemExit):
            self.recover()
        self.assertTrue(self.output.is_symlink())
        self.output.unlink()
        self.ciphertext = self.metadata
        with self.assertRaises(SystemExit):
            self.recover()
        self.subprocess_run.assert_not_called()

    def test_output_replaced_at_publication_is_reported_and_preserved(self) -> None:
        def replace(source: str, target: Path) -> None:
            target.write_bytes(b"other")

        with patch("os.link", side_effect=replace), self.assertRaises(SystemExit):
            self.recover()
        self.assertEqual(self.output.read_bytes(), b"other")
