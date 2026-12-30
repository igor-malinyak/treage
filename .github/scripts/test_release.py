"""Release decisions with local GitHub and PyPI fixtures."""

import base64
import hashlib
import json
import tempfile
import unittest
from contextlib import chdir
from pathlib import Path
from unittest.mock import patch

import assets
import pypi
import review
import tag
import version


class TagTests(unittest.TestCase):
    def setUp(self) -> None:
        connection = self.enterContext(patch.object(pypi, "HTTPSConnection"))
        self.response = connection.return_value.getresponse.return_value
        self.response.status = 404

    def test_published_version_blocks_new_tags(self) -> None:
        self.response.status = 200
        self.response.read.return_value = b'{"urls":[]}'
        for candidate in (True, False):
            with self.assertRaisesRegex(SystemExit, "already exists on PyPI"):
                tag.select("1.2.9", "new", {}, candidate=candidate)

    def test_unavailable_pypi_blocks_new_tags_with_retry_advice(self) -> None:
        for status in (429, 503):
            self.response.status = status
            for candidate in (True, False):
                with (
                    self.subTest(status=status, candidate=candidate),
                    self.assertRaisesRegex(
                        SystemExit, rf"Treage 1\.2\.9 on PyPI .*HTTP {status}.*Retry"
                    ),
                ):
                    tag.select("1.2.9", "new", {}, candidate=candidate)

    def test_candidate_number_is_per_version_and_commit(self) -> None:
        tags = {"v1.2.9rc1": "first", "v1.2.9rc9": "second", "v1.2.90rc20": "other"}
        self.assertEqual(
            tag.select("1.2.9", "first", tags, candidate=True), "v1.2.9rc1"
        )
        self.assertEqual(tag.select("1.2.9", "new", tags, candidate=True), "v1.2.9rc10")
        self.assertEqual(tag.select("1.3.0", "new", tags, candidate=True), "v1.3.0rc1")

    def test_stable_tag_can_only_be_reused_at_the_reviewed_commit(self) -> None:
        tags = {"v1.2.9": "first"}
        self.assertEqual(tag.select("1.2.9", "first", tags, candidate=False), "v1.2.9")
        with self.assertRaises(SystemExit):
            tag.select("1.2.9", "first", tags, candidate=True)
        with self.assertRaises(SystemExit):
            tag.select("1.2.9", "other", tags, candidate=False)


class VersionTests(unittest.TestCase):
    def test_bump_preserves_other_work_and_uses_the_original_blob(self) -> None:
        source = b'"""Example\n__version__ = "0.1.0"\n"""\n__version__ = "1.2.9"\n# new work\n'
        blob = {
            "type": "file",
            "content": base64.b64encode(source).decode(),
            "sha": "blob",
        }
        change = version.bump(blob, "1.2.9")
        if not change:
            self.fail("Expected the release version to be bumped")
        self.assertEqual(change["sha"], "blob")
        self.assertEqual(change["branch"], "main")
        self.assertEqual(change["message"], "[skip ci] bump version to 1.2.10")
        self.assertEqual(
            base64.b64decode(change["content"]), source.replace(b"1.2.9", b"1.2.10")
        )
        self.assertIsNone(version.bump(blob, "1.2.8"))
        self.assertIsNone(version.bump({**blob, "content": change["content"]}, "1.2.9"))

    def test_ambiguous_declarations_stop_the_bump(self) -> None:
        for source in (
            b'__version__ = "1.2.3"\n' * 2,
            b'"""\n__version__ = "1.2.3"\n"""\n',
        ):
            with self.assertRaises(SystemExit):
                version.read_version(source)


class ReviewTests(unittest.TestCase):
    def test_candidate_must_match_tag_commit_and_repository(self) -> None:
        header = (
            "Candidate [v1.2.3rc1](https://github.com/org/repo/tree/v1.2.3rc1) · abc · "
            "[Checks](https://github.com/org/repo/actions/runs/55)"
        )
        body = header + "\r\n\r\n- Change"

        def check(text: str) -> str:
            return review.run_id(text, "org/repo", "v1.2.3rc1", "abc")

        self.assertEqual(check(body), "55")
        for before, after in [
            ("abc", "other"),
            ("rc1", "rc2"),
            ("org/repo", "other/repo"),
            ("55", "invalid"),
        ]:
            with self.subTest(field=before), self.assertRaises(SystemExit):
                check(body.replace(before, after))
        for notes in ("", "<!-- draft -->", header, "[Codex Security](url)"):
            with self.subTest(notes=notes), self.assertRaises(SystemExit):
                check(header + "\n" + notes)

    def test_owner_uploaded_scan_is_required_for_release(self) -> None:
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        Path("report.md").write_bytes(b"Report")
        Path("findings.json").write_bytes(b"[{}]")
        findings = hashlib.sha256(b"[{}]").hexdigest()
        scan = {
            "status": "completed",
            "target": {"revision": "abc"},
            "artifacts": [{"path": "findings.json", "sha256": findings}],
        }
        Path("scan-manifest.json").write_text(json.dumps({"scan": scan}))
        digests = {
            name: hashlib.sha256(Path(name).read_bytes()).hexdigest()
            for name in review.REVIEW_FILES
        }
        files = [
            {"name": name, "uploader": {"id": 42}, "digest": "sha256:" + digest}
            for name, digest in digests.items()
        ]
        data = {
            "prerelease": True,
            "immutable": True,
            "draft": False,
            "assets": files,
        }
        self.assertEqual(review.validate(data, "42", "abc"), digests)
        with self.assertRaisesRegex(SystemExit, "candidate SHA"):
            review.validate(data, "42", "other")
        for bad in [
            {"draft": True},
            {"immutable": False},
            {"prerelease": False},
            {"assets": files[:-1]},
            {"assets": [*files, files[0]]},
            {"assets": [*files[:-1], {**files[-1], "uploader": {"id": 1}}]},
            {"assets": [*files[:-1], {**files[-1], "digest": "sha256:wrong"}]},
        ]:
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                review.validate({**data, **bad}, "42", "abc")
        for bad in ({"status": "running"}, {"artifacts": []}):
            manifest = json.dumps({"scan": {**scan, **bad}}).encode()
            with self.subTest(scan=bad), self.assertRaises(SystemExit):
                review.validate_scan(manifest, "abc", findings)
        with self.assertRaisesRegex(SystemExit, "findings.json"):
            review.validate_scan(
                Path("scan-manifest.json").read_bytes(), "abc", "wrong"
            )
        Path("report.md").write_bytes(b" \n")
        with self.assertRaisesRegex(SystemExit, "empty"):
            review.validate(data, "42", "abc")


class PublicationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        Path("dist").mkdir()
        self.wheel = Path("dist/treage-1.2.3-py3-none-any.whl")
        self.sdist = Path("dist/treage-1.2.3.tar.gz")
        self.wheel.write_bytes(b"wheel")
        self.sdist.write_bytes(b"sdist")
        self.uploads = [
            {
                "filename": f.name,
                "yanked": False,
                "digests": {"sha256": hashlib.sha256(f.read_bytes()).hexdigest()},
            }
            for f in (self.wheel, self.sdist)
        ]
        self.info = {
            "version": "1.2.3",
            "description": "Treage",
            "description_content_type": "text/markdown",
        }

    def test_index_failure_preserves_the_status_and_stages_nothing(self) -> None:
        with patch.object(pypi, "HTTPSConnection") as connection:
            connection.return_value.getresponse.return_value.status = 429
            with self.assertRaisesRegex(SystemExit, "HTTP 429"):
                pypi.stage_or_verify_files("1.2.3", stage=True)
        self.assertFalse(Path("to-publish").exists())

    def test_only_the_missing_package_is_staged(self) -> None:
        with patch.object(pypi, "lookup", return_value={"urls": self.uploads[:1]}):
            pypi.stage_or_verify_files("1.2.3", stage=True)
        self.assertEqual(
            list(Path("to-publish").iterdir()), [Path("to-publish") / self.sdist.name]
        )

    def test_post_publication_checks_wait_for_the_full_release(self) -> None:
        complete = {"urls": self.uploads, "info": self.info}
        with (
            patch.object(pypi, "lookup", side_effect=[None, OSError(), complete]),
            patch("time.sleep") as sleep,
        ):
            pypi.stage_or_verify_files("1.2.3", stage=False)
        self.assertEqual(sleep.call_count, 2)
        self.info["description"] = ""
        with (
            patch.object(pypi, "lookup", return_value=complete),
            self.assertRaises(SystemExit),
        ):
            pypi.stage_or_verify_files("1.2.3", stage=False)

    def test_verification_retries_for_about_five_minutes(self) -> None:
        with (
            patch.object(pypi, "lookup", side_effect=OSError("offline")) as lookup,
            patch("time.sleep") as sleep,
            self.assertRaisesRegex(SystemExit, "offline"),
        ):
            pypi.stage_or_verify_files("1.2.3", stage=False)
        self.assertEqual(lookup.call_count, 31)
        self.assertEqual(sleep.call_count, 30)
        sleep.assert_called_with(10)

    def test_conflicts_and_yanked_files_block_all_uploads(self) -> None:
        for bad in [
            {"yanked": True},
            {"filename": "unknown"},
            {"digests": {"sha256": "wrong"}},
        ]:
            with (
                patch.object(
                    pypi, "lookup", return_value={"urls": [{**self.uploads[0], **bad}]}
                ),
                self.assertRaises(SystemExit),
            ):
                pypi.stage_or_verify_files("1.2.3", stage=True)
            self.assertFalse(Path("to-publish").exists())

    def test_github_attachments_must_include_the_unchanged_review(self) -> None:
        reports = [Path("codex-security-" + name) for name in review.REVIEW_FILES]
        for file in reports:
            file.write_bytes(file.name.encode())
        published = [
            {
                "name": f.name,
                "digest": "sha256:" + hashlib.sha256(f.read_bytes()).hexdigest(),
            }
            for f in (self.wheel, self.sdist, *reports)
        ]
        self.assertEqual(assets.github_missing("1.2.3", published[:2]), reports)
        self.assertEqual(assets.github_missing("1.2.3", published), [])
        reports[-1].write_bytes(b"edited")
        with self.assertRaises(SystemExit):
            assets.github_missing("1.2.3", published)
