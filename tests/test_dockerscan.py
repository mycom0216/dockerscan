import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dockerscan.cli import main  # noqa: E402
from dockerscan.parser import ParseError, parse  # noqa: E402
from dockerscan.report import build_report, to_json, to_markdown  # noqa: E402
from dockerscan.rules import run_rules  # noqa: E402

SAMPLES = ROOT / "samples"
FAKE_SECRETS = ["hunter2-fake-value", "fake-token-0000"]


def findings(text):
    return run_rules(parse(text))


def ids(text):
    return [f.rule_id for f in findings(text)]


def run_cli(*argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = main(list(argv))
    return code, buf.getvalue()


# 파서가 여러 줄 지시문, 스테이지 소속과 원본 위치를 올바르게 복원하는지 본다.
class TestParser(unittest.TestCase):
    def test_line_continuation_joins_and_tracks_lines(self):
        df = parse("FROM a:1\nRUN echo one \\\n    && echo two\nCMD x\n")
        run = [i for i in df.instructions if i.cmd == "RUN"][0]
        self.assertEqual((run.line, run.end_line), (2, 3))
        self.assertEqual(run.args, "echo one && echo two")

    def test_comments_and_blank_lines_inside_continuation(self):
        df = parse("FROM a:1\nRUN a \\\n  # note\n\n  && b\n")
        run = [i for i in df.instructions if i.cmd == "RUN"][0]
        self.assertEqual(run.args, "a && b")

    def test_multistage_names_and_bases(self):
        df = parse("FROM x:1 AS build\nRUN a\nFROM --platform=linux/amd64 y:2 as final\nRUN b\n")
        self.assertEqual([(s.base, s.name) for s in df.stages], [("x:1", "build"), ("y:2", "final")])
        self.assertEqual([i.stage for i in df.instructions if i.cmd == "RUN"], [0, 1])

    def test_arg_before_first_from_is_stage_minus_one(self):
        df = parse("ARG V=1\nFROM a:${V}\n")
        self.assertEqual(df.instructions[0].stage, -1)

    def test_no_from_raises(self):
        with self.assertRaises(ParseError):
            parse("RUN echo hi\n")

    def test_from_without_image_raises(self):
        with self.assertRaises(ParseError):
            parse("FROM --platform=linux/amd64\n")

    def test_heredoc_body_is_skipped(self):
        df = parse("FROM a:1\nRUN <<EOF\napt-get install -y curl\nEOF\nUSER app\n")
        self.assertEqual([i.cmd for i in df.instructions], ["FROM", "RUN", "USER"])

    def test_heredoc_without_terminator_does_not_swallow_file(self):
        df = parse('FROM a:1\nRUN echo "x <<EOF"\nUSER app\n')
        self.assertEqual([i.cmd for i in df.instructions], ["FROM", "RUN", "USER"])

    def test_lowercase_commands_are_normalized(self):
        df = parse("from a:1\nrun echo hi\n")
        self.assertEqual([i.cmd for i in df.instructions], ["FROM", "RUN"])


class TestRuleFromTag(unittest.TestCase):
    def test_untagged_is_flagged(self):
        self.assertIn("DS001", ids("FROM ubuntu\nUSER a\nHEALTHCHECK CMD x\n"))

    def test_latest_is_flagged(self):
        self.assertIn("DS001", ids("FROM ubuntu:latest\nUSER a\nHEALTHCHECK CMD x\n"))

    def test_registry_with_port_but_no_tag_is_flagged(self):
        self.assertIn("DS001", ids("FROM localhost:5000/team/app\nUSER a\nHEALTHCHECK CMD x\n"))

    def test_tag_digest_scratch_variable_and_stage_ref_are_ok(self):
        text = ("FROM python:3.12 AS a\nFROM scratch AS b\nFROM nginx@sha256:abc AS c\n"
                "FROM python:${V} AS d\nFROM a AS e\nUSER u\nHEALTHCHECK CMD x\n")
        self.assertNotIn("DS001", ids(text))


class TestRuleUser(unittest.TestCase):
    def test_missing_user_is_high(self):
        f = [x for x in findings("FROM a:1\nHEALTHCHECK CMD x\n") if x.rule_id == "DS002"]
        self.assertEqual([x.severity for x in f], ["HIGH"])

    def test_user_root_and_zero_flagged(self):
        for user in ("root", "0", "root:root"):
            with self.subTest(user=user):
                self.assertIn("DS002", ids(f"FROM a:1\nUSER {user}\nHEALTHCHECK CMD x\n"))

    def test_non_root_user_ok(self):
        self.assertNotIn("DS002", ids("FROM a:1\nUSER app\nHEALTHCHECK CMD x\n"))

    def test_user_variable_is_not_flagged(self):
        self.assertNotIn("DS002", ids("FROM a:1\nUSER $APP_USER\nHEALTHCHECK CMD x\n"))

    def test_only_final_stage_matters(self):
        text = "FROM a:1 AS build\nUSER root\nFROM b:1\nUSER app\nHEALTHCHECK CMD x\n"
        self.assertNotIn("DS002", ids(text))

    def test_root_is_inherited_through_stage_reference(self):
        text = "FROM a:1 AS base\nUSER root\nFROM base\nHEALTHCHECK CMD x\n"
        self.assertIn("DS002", ids(text))


class TestRuleAdd(unittest.TestCase):
    BASE = "FROM a:1\nUSER u\nHEALTHCHECK CMD x\n"

    def test_add_plain_file_is_low(self):
        f = [x for x in findings(self.BASE + "ADD conf.yml /etc/\n") if x.rule_id == "DS003"]
        self.assertEqual([x.severity for x in f], ["LOW"])

    def test_add_url_is_medium_and_url_is_not_printed(self):
        url = "https://user:tok3n@example.com/x.sh?token=abc"
        f = [x for x in findings(self.BASE + f"ADD {url} /x.sh\n") if x.rule_id == "DS003"]
        self.assertEqual([x.severity for x in f], ["MEDIUM"])
        self.assertNotIn("tok3n", f[0].message)
        self.assertNotIn("example.com", f[0].message)

    def test_add_tar_archive_is_ok(self):
        self.assertNotIn("DS003", ids(self.BASE + "ADD app.tar.gz /opt/\n"))

    def test_add_url_with_checksum_is_ok(self):
        text = self.BASE + "ADD --checksum=sha256:abc https://example.com/x /x\n"
        self.assertNotIn("DS003", ids(text))

    def test_copy_is_ok(self):
        self.assertNotIn("DS003", ids(self.BASE + "COPY a /b\n"))


class TestRuleApt(unittest.TestCase):
    BASE = "FROM a:1\nUSER u\nHEALTHCHECK CMD x\n"

    def test_install_without_cleanup_flagged(self):
        self.assertIn("DS004", ids(self.BASE + "RUN apt-get install -y --no-install-recommends curl=1\n"))

    def test_cleanup_in_same_run_ok(self):
        text = self.BASE + ("RUN apt-get update && apt-get install -y --no-install-recommends curl=1"
                            " && rm -rf /var/lib/apt/lists/*\n")
        self.assertNotIn("DS004", ids(text))

    def test_cleanup_in_other_run_does_not_count(self):
        text = (self.BASE + "RUN apt-get install -y --no-install-recommends curl=1\n"
                "COPY a b\nRUN rm -rf /var/lib/apt/lists/*\n")
        self.assertIn("DS004", ids(text))

    def test_no_install_recommends_missing_flagged(self):
        self.assertIn("DS005", ids(self.BASE + "RUN apt-get install -y curl=1\n"))

    def test_no_install_recommends_present_ok(self):
        self.assertNotIn("DS005", ids(self.BASE + "RUN apt install -y --no-install-recommends curl=1\n"))

    def test_apt_get_update_alone_is_not_flagged(self):
        got = ids(self.BASE + "RUN apt-get update\n")
        self.assertNotIn("DS004", got)
        self.assertNotIn("DS005", got)

    def test_env_prefix_before_apt_is_understood(self):
        text = self.BASE + "RUN DEBIAN_FRONTEND=noninteractive apt-get install -y curl=1\n"
        self.assertIn("DS005", ids(text))


class TestRulePinning(unittest.TestCase):
    BASE = "FROM a:1\nUSER u\nHEALTHCHECK CMD x\n"

    def test_unpinned_apt_lists_package_names(self):
        f = [x for x in findings(self.BASE + "RUN apt-get install -y curl git=1:2.39\n") if x.rule_id == "DS006"]
        self.assertEqual(len(f), 1)
        self.assertIn("curl", f[0].message)
        self.assertNotIn("git,", f[0].message)

    def test_pinned_apt_ok(self):
        self.assertNotIn("DS006", ids(self.BASE + "RUN apt-get install -y curl=7.88\n"))

    def test_unpinned_pip_flagged(self):
        self.assertIn("DS006", ids(self.BASE + "RUN pip install flask requests==2.31\n"))

    def test_pinned_pip_ok(self):
        self.assertNotIn("DS006", ids(self.BASE + "RUN pip install flask==3.0 requests==2.31\n"))

    def test_pip_requirements_file_is_not_flagged(self):
        self.assertNotIn("DS006", ids(self.BASE + "RUN pip install --no-cache-dir -r requirements.txt\n"))

    def test_pip_local_path_and_url_are_not_flagged(self):
        text = self.BASE + "RUN pip install . ./pkg.whl https://example.com/x.tar.gz\n"
        self.assertNotIn("DS006", ids(text))

    def test_python_dash_m_pip_is_recognized(self):
        self.assertIn("DS006", ids(self.BASE + "RUN python3 -m pip install flask\n"))

    def test_long_package_list_is_truncated(self):
        pk = " ".join(f"pkg{i}" for i in range(9))
        f = [x for x in findings(self.BASE + f"RUN apt-get install -y {pk}\n") if x.rule_id == "DS006"]
        self.assertIn("외 4개", f[0].message)


class TestRuleSecrets(unittest.TestCase):
    BASE = "FROM a:1\nUSER u\nHEALTHCHECK CMD x\n"

    def test_env_and_arg_with_value_are_high_and_value_hidden(self):
        text = self.BASE + "ENV DB_PASSWORD=s3cr3t-value\nARG API_TOKEN=tok-value-123\n"
        f = [x for x in findings(text) if x.rule_id == "DS007"]
        self.assertEqual([x.severity for x in f], ["HIGH", "HIGH"])
        for x in f:
            self.assertNotIn("s3cr3t-value", x.message)
            self.assertNotIn("tok-value-123", x.message)

    def test_old_style_env_key_space_value(self):
        self.assertIn("DS007", ids(self.BASE + "ENV SECRET_KEY topsecret\n"))

    def test_multiple_pairs_in_one_env(self):
        f = [x for x in findings(self.BASE + "ENV A=1 DB_PASSWORD=x B=2\n") if x.rule_id == "DS007"]
        self.assertEqual(len(f), 1)

    def test_variable_reference_and_empty_value_are_ok(self):
        text = self.BASE + "ENV API_KEY=$BUILD_KEY\nARG DB_PASSWORD\nARG TOKEN=\n"
        self.assertNotIn("DS007", ids(text))

    def test_file_suffix_keys_are_ok(self):
        self.assertNotIn("DS007", ids(self.BASE + "ENV DB_PASSWORD_FILE=/run/secrets/db\n"))

    def test_non_secret_key_is_ok(self):
        self.assertNotIn("DS007", ids(self.BASE + "ENV APP_MODE=production\n"))


# 검사하는 단계와 상속된 설정, 명시된 비활성화를 서로 다른 경우로 검증한다.
class TestRuleHealthcheck(unittest.TestCase):
    def test_missing_flagged(self):
        self.assertIn("DS008", ids("FROM a:1\nUSER u\n"))

    def test_present_ok(self):
        self.assertNotIn("DS008", ids("FROM a:1\nUSER u\nHEALTHCHECK CMD curl -f x\n"))

    def test_none_counts_as_missing(self):
        self.assertIn("DS008", ids("FROM a:1\nUSER u\nHEALTHCHECK NONE\n"))

    def test_inherited_healthcheck_is_ok(self):
        text = "FROM a:1 AS base\nHEALTHCHECK CMD x\nFROM base\nUSER u\n"
        self.assertNotIn("DS008", ids(text))


class TestRuleConsecutiveRun(unittest.TestCase):
    def test_three_consecutive_runs_flagged_at_first(self):
        f = [x for x in findings("FROM a:1\nRUN a\nRUN b\nRUN c\nUSER u\nHEALTHCHECK CMD x\n")
             if x.rule_id == "DS009"]
        self.assertEqual([x.line for x in f], [2])

    def test_two_runs_ok(self):
        self.assertNotIn("DS009", ids("FROM a:1\nRUN a\nRUN b\nUSER u\nHEALTHCHECK CMD x\n"))

    def test_other_instruction_breaks_the_run(self):
        text = "FROM a:1\nRUN a\nRUN b\nWORKDIR /x\nRUN c\nUSER u\nHEALTHCHECK CMD x\n"
        self.assertNotIn("DS009", ids(text))

    def test_stages_are_not_merged(self):
        text = "FROM a:1 AS s\nRUN a\nRUN b\nFROM b:1\nRUN c\nUSER u\nHEALTHCHECK CMD x\n"
        self.assertNotIn("DS009", ids(text))


class TestRuleCopyOrder(unittest.TestCase):
    TAIL = "USER u\nHEALTHCHECK CMD x\n"

    def test_copy_all_before_install_flagged_at_copy_line(self):
        f = [x for x in findings("FROM a:1\nCOPY . .\nRUN pip install -r r.txt\n" + self.TAIL)
             if x.rule_id == "DS010"]
        self.assertEqual([x.line for x in f], [2])

    def test_manifest_first_then_install_then_copy_all_ok(self):
        text = "FROM a:1\nCOPY r.txt .\nRUN pip install -r r.txt\nCOPY . .\n" + self.TAIL
        self.assertNotIn("DS010", ids(text))

    def test_copy_from_other_stage_is_ignored(self):
        text = "FROM a:1 AS b\nFROM c:1\nCOPY --from=b . .\nRUN npm ci\n" + self.TAIL
        self.assertNotIn("DS010", ids(text))

    def test_npm_ci_and_go_mod_download_are_dependency_installs(self):
        for run in ("npm ci", "go mod download", "yarn install", "bundle install"):
            with self.subTest(run=run):
                self.assertIn("DS010", ids(f"FROM a:1\nCOPY . /src\nRUN {run}\n" + self.TAIL))

    def test_non_dependency_run_after_copy_is_ok(self):
        text = "FROM a:1\nCOPY . .\nRUN make build\n" + self.TAIL
        self.assertNotIn("DS010", ids(text))

    def test_json_form_copy_is_understood(self):
        text = 'FROM a:1\nCOPY [".", "/app"]\nRUN npm ci\n' + self.TAIL
        self.assertIn("DS010", ids(text))


class TestRuleExpose(unittest.TestCase):
    TAIL = "USER u\nHEALTHCHECK CMD x\n"

    def test_port_22_variants_flagged(self):
        for arg in ("22", "22/tcp", "8080 22", "20-30"):
            with self.subTest(arg=arg):
                self.assertIn("DS011", ids(f"FROM a:1\nEXPOSE {arg}\n" + self.TAIL))

    def test_other_ports_ok(self):
        for arg in ("80", "8080/tcp", "2222", "23-30"):
            with self.subTest(arg=arg):
                self.assertNotIn("DS011", ids(f"FROM a:1\nEXPOSE {arg}\n" + self.TAIL))


class TestSamples(unittest.TestCase):
    def analyze(self, name):
        return findings((SAMPLES / name).read_text(encoding="utf-8"))

    def test_good_sample_has_no_findings(self):
        self.assertEqual(self.analyze("01_good.Dockerfile"), [])

    def test_bad_sample_rule_counts(self):
        got = Counter(f.rule_id for f in self.analyze("02_bad.Dockerfile"))
        self.assertEqual(dict(got), {
            "DS001": 1, "DS002": 1, "DS003": 2, "DS004": 1, "DS005": 1, "DS006": 2,
            "DS007": 2, "DS008": 1, "DS009": 1, "DS010": 1, "DS011": 1})

    def test_bad_sample_severity_counts(self):
        got = Counter(f.severity for f in self.analyze("02_bad.Dockerfile"))
        self.assertEqual(dict(got), {"HIGH": 3, "MEDIUM": 5, "LOW": 6})

    def test_mixed_sample_expected_findings(self):
        got = [(f.rule_id, f.line) for f in self.analyze("03_mixed.Dockerfile")]
        self.assertEqual(got, [("DS001", 2), ("DS006", 14), ("DS002", 18), ("DS011", 20), ("DS008", 22)])


# 비밀로 분류하는 것뿐 아니라 리포트 출력에서 입력 값이 숨겨지는지도 확인한다.
class TestSecretMasking(unittest.TestCase):
    def test_fake_secrets_never_appear_in_any_output(self):
        for fmt in ("md", "json"):
            for name in ("01_good.Dockerfile", "02_bad.Dockerfile", "03_mixed.Dockerfile"):
                with self.subTest(fmt=fmt, name=name):
                    code, out = run_cli("check", str(SAMPLES / name), "--format", fmt)
                    for secret in FAKE_SECRETS:
                        self.assertNotIn(secret, out)

    def test_add_url_does_not_appear_in_output(self):
        _, out = run_cli("check", str(SAMPLES / "02_bad.Dockerfile"), "--format", "json")
        self.assertNotIn("example.com/tool.sh", out)


class TestReport(unittest.TestCase):
    def setUp(self):
        _, out = run_cli("check", str(SAMPLES / "02_bad.Dockerfile"), str(SAMPLES / "01_good.Dockerfile"),
                         "--format", "json")
        self.data = json.loads(out)

    def test_json_top_level_keys(self):
        self.assertEqual(set(self.data), {"tool", "version", "summary", "files", "errors"})
        self.assertEqual(self.data["tool"], "dockerscan")

    def test_summary_numbers_are_consistent(self):
        s = self.data["summary"]
        self.assertEqual(s["files"], 2)
        self.assertEqual(s["findings"], 14)
        self.assertEqual(s["by_severity"], {"HIGH": 3, "MEDIUM": 5, "LOW": 6})
        self.assertEqual(sum(s["by_rule"].values()), s["findings"])

    def test_finding_fields(self):
        f = self.data["files"][0]["findings"][0]
        self.assertEqual(set(f), {"rule_id", "severity", "line", "stage", "message", "hint"})

    def test_markdown_contains_summary_table_and_escapes_pipes(self):
        md = to_markdown(build_report([], []))
        self.assertIn("# DockerScan 리포트", md)
        from dockerscan.rules import Finding
        rep = build_report([{"path": "x", "instructions": 1, "stages": 1,
                             "findings": [Finding("DS001", "LOW", 1, 0, "a|b", "h")]}], [])
        self.assertIn("a\\|b", to_markdown(rep))
        self.assertIn('"rule_id": "DS001"', to_json(rep))

    def test_output_is_deterministic(self):
        _, a = run_cli("check", str(SAMPLES / "02_bad.Dockerfile"), "--format", "json")
        _, b = run_cli("check", str(SAMPLES / "02_bad.Dockerfile"), "--format", "json")
        self.assertEqual(a, b)


# 실제 명령 호출에서 부분 실패 결과와 종료 코드 계약을 확인한다.
class TestCli(unittest.TestCase):
    def test_default_exit_zero_even_with_findings(self):
        code, out = run_cli("check", str(SAMPLES / "02_bad.Dockerfile"))
        self.assertEqual(code, 0)
        self.assertIn("DS002", out)

    def test_fail_on_high_exits_one_for_bad_sample(self):
        self.assertEqual(run_cli("check", str(SAMPLES / "02_bad.Dockerfile"), "--fail-on", "high")[0], 1)

    def test_fail_on_exits_zero_for_good_sample(self):
        for level in ("low", "medium", "high"):
            self.assertEqual(run_cli("check", str(SAMPLES / "01_good.Dockerfile"), "--fail-on", level)[0], 0)

    def test_fail_on_threshold_is_inclusive_and_ordered(self):
        mixed = str(SAMPLES / "03_mixed.Dockerfile")  # HIGH 1 / MEDIUM 2 / LOW 2
        self.assertEqual(run_cli("check", mixed, "--fail-on", "high")[0], 1)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Dockerfile"
            p.write_text("FROM a:1\nUSER u\nHEALTHCHECK CMD x\nRUN apt-get install -y --no-install-recommends "
                         "c=1 && rm -rf /var/lib/apt/lists/*\nEXPOSE 22\n", encoding="utf-8")
            self.assertEqual(run_cli("check", str(p), "--fail-on", "high")[0], 0)
            self.assertEqual(run_cli("check", str(p), "--fail-on", "medium")[0], 1)

    def test_missing_file_exits_two_and_still_reports_other_files(self):
        code, out = run_cli("check", str(SAMPLES / "01_good.Dockerfile"), str(SAMPLES / "nope.Dockerfile"))
        self.assertEqual(code, 2)
        self.assertIn("입력 오류", out)
        self.assertIn("01_good.Dockerfile", out)

    def test_file_without_from_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Dockerfile"
            p.write_text("RUN echo hi\n", encoding="utf-8")
            code, out = run_cli("check", str(p), "--format", "json")
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out)["summary"]["errors"], 1)

    def test_non_utf8_file_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Dockerfile"
            p.write_bytes(b"FROM a:1\n\xff\xfe\x80 bad\n")
            self.assertEqual(run_cli("check", str(p))[0], 2)

    def test_utf8_bom_is_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Dockerfile"
            p.write_bytes("﻿FROM a:1\n".encode("utf-8"))
            self.assertEqual(run_cli("check", str(p))[0], 0)

    def test_usage_errors_exit_two(self):
        for argv in ([], ["check"], ["check", "x", "--format", "xml"], ["check", "x", "--fail-on", "bogus"]):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    main(argv)
                self.assertEqual(cm.exception.code, 2)

    def test_python_dash_m_entry_point(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONIOENCODING="utf-8")
        r = subprocess.run([sys.executable, "-m", "dockerscan", "check", str(SAMPLES / "01_good.Dockerfile"),
                            "--format", "json"], capture_output=True, env=env, timeout=30)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout.decode("utf-8"))["summary"]["findings"], 0)


class TestNoNetworkNoDocker(unittest.TestCase):
    def test_source_does_not_import_network_or_process_modules(self):
        banned = ("socket", "urllib", "http", "requests", "subprocess", "docker")
        for py in (ROOT / "src" / "dockerscan").glob("*.py"):
            for line in py.read_text(encoding="utf-8").splitlines():
                s = line.strip()
                if s.startswith(("import ", "from ")):
                    mod = s.split()[1].split(".")[0]
                    self.assertNotIn(mod, banned, f"{py.name}: {s}")


if __name__ == "__main__":
    unittest.main()
