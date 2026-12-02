from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .parser import ParseError, parse
from .report import build_report, to_json, to_markdown
from .rules import SEVERITY_RANK, run_rules


def analyze_text(text: str) -> tuple[dict, list]:
    df = parse(text)
    findings = run_rules(df)
    return {"instructions": len(df.instructions), "stages": len(df.stages)}, findings


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(prog="dockerscan", description="Dockerfile 모범사례 점검기")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="Dockerfile 을 점검합니다")
    c.add_argument("files", nargs="+")
    c.add_argument("--format", choices=["md", "json"], default="md")
    c.add_argument("--fail-on", choices=["none", "low", "medium", "high"], default="none",
                   help="이 심각도 이상의 지적이 있으면 종료 코드 1")
    args = p.parse_args(argv)

    results: list[dict] = []
    errors: list[dict] = []
    for path in args.files:
        try:
            text = Path(path).read_bytes().decode("utf-8-sig")
            meta, findings = analyze_text(text)
        except (OSError, UnicodeDecodeError) as e:
            errors.append({"path": path, "message": f"읽을 수 없습니다({type(e).__name__})"})
            continue
        except ParseError as e:
            errors.append({"path": path, "message": str(e)})
            continue
        results.append({"path": path, **meta, "findings": findings})

    report = build_report(results, errors)
    print(to_json(report) if args.format == "json" else to_markdown(report))

    if errors:
        return 2
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on.upper()]
        if any(SEVERITY_RANK[f.severity] >= threshold for r in results for f in r["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
