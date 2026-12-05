"""Dockerfile 파서: 줄 연속(\\), 주석, 빈 줄, 멀티스테이지 FROM, 히어독을 처리한다.

완전한 Dockerfile 문법 구현이 아니라 점검에 필요한 만큼만 해석한다.
"""
from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from functools import cached_property


class ParseError(ValueError):
    """점검할 수 없는 입력(예: FROM 이 없음)."""


@dataclass(frozen=True)
class Instruction:
    line: int       # 시작 행(1부터)
    end_line: int   # 끝 행(줄 연속 포함)
    cmd: str        # 대문자 명령어
    args: str       # 줄 연속을 이어 붙인 인자 문자열
    stage: int      # 속한 스테이지 인덱스(첫 FROM 이전은 -1)


@dataclass(frozen=True)
class Stage:
    index: int
    line: int
    base: str
    name: str | None


@dataclass
class Dockerfile:
    instructions: list[Instruction]
    stages: list[Stage]

    @cached_property
    def by_stage(self) -> dict[int, list[Instruction]]:
        """스테이지 인덱스 -> 그 스테이지의 명령 목록(한 번만 계산)."""
        grouped: dict[int, list[Instruction]] = {}
        for ins in self.instructions:
            grouped.setdefault(ins.stage, []).append(ins)
        return grouped


_HEREDOC = re.compile(r"(?:^|\s)<<-?[\"']?([A-Za-z_][A-Za-z0-9_]*)[\"']?")
_HEREDOC_CMDS = {"RUN", "COPY", "ADD"}


def parse(text: str) -> Dockerfile:
    lines = text.splitlines()
    n = len(lines)
    instructions: list[Instruction] = []
    stages: list[Stage] = []
    # 첫 FROM 이전의 전역 ARG는 아직 어느 스테이지에도 속하지 않아 -1로 표시한다.
    stage = -1
    i = 0
    while i < n:
        s = lines[i].strip()
        if not s or s.startswith("#"):
            i += 1
            continue
        # 여러 물리 행을 한 지시문으로 합치되 보고서가 가리킬 원본 시작/끝 행은 유지한다.
        start = i
        parts: list[str] = []
        last = i
        while True:
            body = lines[i].rstrip()
            if body.endswith("\\"):
                parts.append(body[:-1].strip())
                last = i
                i += 1
                # 연속 중간의 주석/빈 줄은 건너뛴다
                while i < n and (not lines[i].strip() or lines[i].strip().startswith("#")):
                    i += 1
                if i >= n:
                    break
                continue
            parts.append(body.strip())
            last = i
            break
        full = " ".join(p for p in parts if p)
        pieces = full.split(None, 1)
        cmd = pieces[0].upper()
        args = pieces[1].strip() if len(pieces) > 1 else ""
        i = last + 1
        # 히어독 본문은 빌드 명령 스트림이 아니다. 종료 태그를 확인한 경우에만 본문을 건너뛴다.
        if cmd in _HEREDOC_CMDS:
            m = _HEREDOC.search(args)
            if m:
                tag = m.group(1)
                j = i
                while j < n and lines[j].strip() != tag:
                    j += 1
                if j < n:  # 종료 태그를 찾은 경우에만 히어독으로 취급
                    last = j
                    i = j + 1
        # FROM이 새 단계 경계를 만든다. 베이스 이미지와 별칭을 남겨 뒤의 단계 상속 판정에서 재사용한다.
        if cmd == "FROM":
            toks = [t for t in args.split() if not t.startswith("--")]
            if not toks:
                raise ParseError(f"{start + 1}행: FROM 인자가 없습니다")
            name = toks[2] if len(toks) >= 3 and toks[1].lower() == "as" else None
            stage += 1
            stages.append(Stage(stage, start + 1, toks[0], name))
        instructions.append(Instruction(start + 1, last + 1, cmd, args, stage))
    if not stages:
        raise ParseError("FROM 명령이 없습니다")
    return Dockerfile(instructions, stages)


def split_flags(args: str) -> tuple[list[str], str]:
    """앞쪽의 --옵션 토큰과 나머지 인자 문자열을 분리한다."""
    flags: list[str] = []
    rest = args.strip()
    while rest.startswith("--"):
        head, _, rest = rest.partition(" ")
        flags.append(head)
        rest = rest.strip()
    return flags, rest


def file_args(args: str) -> tuple[list[str], list[str]]:
    """COPY/ADD 인자를 (옵션, 토큰 목록)으로 분해한다. JSON 형식도 지원."""
    flags, rest = split_flags(args)
    # JSON 인자 형식과 셸 단어 형식 모두 동일한 토큰 목록을 반환하므로 규칙은 구문 차이를 몰라도 된다.
    if rest.startswith("["):
        try:
            arr = json.loads(rest)
            if isinstance(arr, list) and all(isinstance(x, str) for x in arr):
                return flags, arr
        except ValueError:
            pass
    try:
        toks = shlex.split(rest)
    except ValueError:
        toks = rest.split()
    return flags, toks


def parse_kv(args: str) -> list[tuple[str, str]]:
    """ENV/ARG 인자를 (키, 값) 목록으로 분해한다. 'K=V K2=V2' 와 'K V' 형식 모두 지원."""
    a = args.strip()
    try:
        toks = shlex.split(a)
    except ValueError:
        toks = a.split()
    if not toks:
        return []
    if "=" in toks[0]:
        out = []
        for t in toks:
            if "=" in t:
                k, _, v = t.partition("=")
                out.append((k, v))
        return out
    return [(toks[0], " ".join(toks[1:]))]
