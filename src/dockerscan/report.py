"""리포트 생성: 구조화 dict, JSON, 마크다운."""
from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .rules import Finding

SEVERITIES = ("HIGH", "MEDIUM", "LOW")


def build_report(results: list[dict], errors: list[dict]) -> dict:
    """results: [{path, instructions, stages, findings: list[Finding]}], errors: [{path, message}]"""
    # 파일별 상세 결과와 전역 합계를 같은 Finding 목록에서 만들어 집계 기준이 어긋나지 않게 한다.
    by_sev: Counter = Counter()
    by_rule: Counter = Counter()
    files = []
    for r in results:
        for f in r["findings"]:
            by_sev[f.severity] += 1
            by_rule[f.rule_id] += 1
        files.append({
            "path": r["path"],
            "instructions": r["instructions"],
            "stages": r["stages"],
            "findings": [f.to_dict() for f in r["findings"]],
        })
    return {
        "tool": "dockerscan",
        "version": __version__,
        "summary": {
            "files": len(results),
            "errors": len(errors),
            "findings": sum(by_sev.values()),
            "by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
            "by_rule": dict(sorted(by_rule.items())),
        },
        "files": files,
        "errors": [dict(e) for e in errors],
    }


def to_json(report: dict) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2)


def _esc(text: str) -> str:
    return text.replace("|", "\\|")


def to_markdown(report: dict) -> str:
    s = report["summary"]
    sev = s["by_severity"]
    out = [
        "# DockerScan 리포트",
        "",
        f"- 분석 파일: {s['files']} · 입력 오류: {s['errors']} · 지적: {s['findings']} "
        f"(HIGH {sev['HIGH']} / MEDIUM {sev['MEDIUM']} / LOW {sev['LOW']})",
        "",
    ]
    for f in report["files"]:
        out += [f"## {f['path']}", "",
                f"인스트럭션 {f['instructions']}개 · 스테이지 {f['stages']}개", ""]
        if not f["findings"]:
            out += ["지적 없음", ""]
            continue
        out += ["| 행 | 심각도 | 규칙 | 설명 |", "|---|---|---|---|"]
        for x in f["findings"]:
            out.append(f"| {x['line']} | {x['severity']} | {x['rule_id']} | {_esc(x['message'])} |")
        out.append("")
        # 같은 규칙이 한 파일에서 여러 번 나와도 대응 힌트는 규칙당 한 번만 제공한다.
        hints = {}
        for x in f["findings"]:
            hints.setdefault(x["rule_id"], x["hint"])
        out.append("조치 힌트:")
        out += [f"- {rid}: {h}" for rid, h in sorted(hints.items())]
        out.append("")
    if report["errors"]:
        out += ["## 입력 오류", ""]
        out += [f"- {e['path']}: {e['message']}" for e in report["errors"]]
        out.append("")
    return "\n".join(out)
