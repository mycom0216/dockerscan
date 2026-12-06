"""점검 규칙 DS001~DS011. 모든 규칙은 정적 문자열 분석이며 도커를 실행하지 않는다.

비밀값 보호: 지적 메시지에는 ENV/ARG 의 값, ADD 의 URL 을 절대 넣지 않는다.
"""
from __future__ import annotations

import re
import shlex
import json
from dataclasses import dataclass, asdict

from .parser import Dockerfile, Instruction, file_args, parse_kv

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
CONSECUTIVE_RUN_THRESHOLD = 3

# 규칙 ID -> (제목, 심각도, 조치 힌트)
RULE_META: dict[str, tuple[str, str, str]] = {
    "DS001": ("태그 없음/latest 베이스 이미지", "MEDIUM",
              "태그를 고정(예: python:3.12-slim)하거나 다이제스트(@sha256:...)를 사용하세요."),
    "DS002": ("root 로 실행", "HIGH",
              "최종 스테이지에 비특권 사용자를 만들고 USER 로 지정하세요."),
    "DS003": ("ADD 사용", "LOW",
              "단순 파일 복사는 COPY 를 쓰세요. 원격 파일은 curl 로 받아 체크섬을 검증하거나 ADD --checksum 을 쓰세요."),
    "DS004": ("apt 캐시 미정리", "MEDIUM",
              "같은 RUN 안에서 rm -rf /var/lib/apt/lists/* 로 정리해 레이어 크기를 줄이세요."),
    "DS005": ("--no-install-recommends 누락", "LOW",
              "apt-get install 에 --no-install-recommends 를 붙여 불필요한 패키지를 줄이세요."),
    "DS006": ("패키지 버전 미고정", "LOW",
              "apt 는 name=version, pip 는 name==version 으로 고정해 재현 가능한 빌드를 만드세요."),
    "DS007": ("비밀로 보이는 ENV/ARG 값", "HIGH",
              "비밀값을 이미지에 넣지 말고 BuildKit secret 이나 런타임 환경변수/시크릿으로 주입하세요."),
    "DS008": ("HEALTHCHECK 없음", "LOW",
              "서비스 이미지라면 HEALTHCHECK 를 추가하세요. 일회성 도구 이미지는 무시해도 됩니다."),
    "DS009": ("연속 RUN 과다", "LOW",
              "연속된 RUN 은 && 로 합쳐 레이어 수를 줄이세요."),
    "DS010": ("의존성 설치 전 COPY . 로 캐시 무효화", "MEDIUM",
              "매니페스트(requirements.txt, package.json 등)만 먼저 COPY 하고 설치한 뒤 소스를 COPY 하세요."),
    "DS011": ("SSH 포트(22) 노출", "MEDIUM",
              "컨테이너에 sshd 를 두지 말고 docker exec 등 다른 접근 방식을 쓰세요."),
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    line: int
    stage: int
    message: str
    hint: str

    def to_dict(self) -> dict:
        return asdict(self)


def _mk(rule_id: str, line: int, stage: int, message: str, severity: str | None = None) -> Finding:
    _, default_sev, hint = RULE_META[rule_id]
    return Finding(rule_id, severity or default_sev, line, stage, message, hint)


# ---------------------------------------------------------------- 쉘 보조 함수
_SPLIT = re.compile(r"\s*(?:&&|\|\||;)\s*")
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def shell_commands(args: str) -> list[list[str]]:
    """RUN 인자를 명령 단위 토큰 목록으로 분해한다(따옴표 안의 && 는 구분하지 못하는 근사)."""
    a = args.strip()
    if a.startswith("["):
        try:
            arr = json.loads(a)
            if isinstance(arr, list) and all(isinstance(x, str) for x in arr):
                return [arr] if arr else []
        except ValueError:
            pass
    cmds: list[list[str]] = []
    for seg in _SPLIT.split(a):
        seg = seg.strip()
        if not seg:
            continue
        try:
            toks = shlex.split(seg)
        except ValueError:
            toks = seg.split()
        while toks and (_ASSIGN.match(toks[0]) or toks[0] == "sudo"):
            toks = toks[1:]
        if toks:
            cmds.append(toks)
    return cmds


def _apt_install(tokens: list[str]) -> list[str] | None:
    if tokens[0] not in ("apt-get", "apt") or "install" not in tokens:
        return None
    pk: list[str] = []
    skip = False
    for t in tokens[tokens.index("install") + 1:]:
        if skip:
            skip = False
            continue
        if t in ("-o", "-t", "--target-release"):
            skip = True
            continue
        if t.startswith("-"):
            continue
        pk.append(t)
    return pk


_PIP_VALUE_FLAGS = {
    "-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
    "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root",
    "--platform", "--python-version", "--implementation", "--abi", "--cache-dir", "--src",
    "--proxy",
}


def _pip_install(tokens: list[str]) -> list[str] | None:
    """pip install 이면 install 뒤 토큰을, 아니면 None."""
    head = tokens[0]
    if re.fullmatch(r"pip(3(\.\d+)?)?", head):
        rest = tokens[1:]
    elif head.startswith("python") and tokens[1:3] == ["-m", "pip"]:
        rest = tokens[3:]
    else:
        return None
    if "install" not in rest:
        return None
    return rest[rest.index("install") + 1:]


def _pip_packages(args: list[str]) -> list[str]:
    pk: list[str] = []
    skip = False
    for t in args:
        if skip:
            skip = False
            continue
        if t in _PIP_VALUE_FLAGS:
            skip = True
            continue
        if t.startswith("-"):
            continue
        pk.append(t)
    return pk


def _is_dep_install(t: list[str]) -> bool:
    if _pip_install(t) is not None:
        return True
    head = t[0]
    if head == "npm":
        return len(t) > 1 and t[1] in ("install", "ci", "i")
    if head in ("yarn", "pnpm", "bundle", "composer", "poetry"):
        return len(t) > 1 and t[1] == "install"
    if head == "go":
        return t[1:3] == ["mod", "download"]
    return False


# 멀티 스테이지 빌드에서는 현재 스테이지가 앞 스테이지를 베이스로 삼을 수 있습니다.
# 따라서 설정의 출처를 찾을 때는 같은 파일의 모든 앞선 명령이 아니라 실제 베이스 체인을 기준으로 판단합니다.
def _chain(df: Dockerfile, idx: int, seen: set[int] | None = None) -> list[Instruction]:
    """스테이지 idx 의 명령을, FROM 으로 참조한 앞선 스테이지 명령(조상) 뒤에 이어 반환."""
    # 상속받은 단계 명령을 앞에 붙여 마지막 USER나 HEALTHCHECK가 최종 적용값이 되도록 순서를 보존한다.
    seen = seen if seen is not None else set()
    if idx in seen:
        return []
    seen.add(idx)
    own = df.by_stage.get(idx, [])
    base = df.stages[idx].base.lower()
    for prev in df.stages[:idx]:
        if prev.name and prev.name.lower() == base:
            return _chain(df, prev.index, seen) + own
    return own


def _short(items: list[str], limit: int = 5) -> str:
    shown = ", ".join(items[:limit])
    return shown + (f" 외 {len(items) - limit}개" if len(items) > limit else "")


# ---------------------------------------------------------------- 규칙 구현
def rule_ds001(df: Dockerfile) -> list[Finding]:
    out = []
    names: set[str] = set()
    for st in df.stages:
        ref = st.base
        low = ref.lower()
        skip = low == "scratch" or "$" in ref or "@" in ref or low in names
        if not skip:
            # 이미지 태그는 마지막 경로 요소 기준으로 본다. 레지스트리 주소의 포트를 이미지 태그로 오인하지 않는다.
            last = ref.rsplit("/", 1)[-1]
            if ":" not in last:
                out.append(_mk("DS001", st.line, st.index,
                               f"베이스 이미지 '{ref}' 에 태그가 없어 latest 로 해석됩니다"))
            elif last.split(":", 1)[1].lower() == "latest":
                out.append(_mk("DS001", st.line, st.index,
                               f"베이스 이미지 '{ref}' 가 latest 태그를 사용합니다"))
        if st.name:
            names.add(st.name.lower())
    return out


# 이미지 보안 지적은 빌드 중간 단계가 아닌 최종 실행 단계의 사용자 설정을 사용한다.
def rule_ds002(df: Dockerfile) -> list[Finding]:
    final = len(df.stages) - 1
    chain = _chain(df, final)
    users = [i for i in chain if i.cmd == "USER" and i.args.strip()]
    if not users:
        return [_mk("DS002", df.stages[final].line, final,
                    "최종 스테이지에 USER 지정이 없어 root 로 실행됩니다")]
    last = users[-1]
    name = last.args.split()[0].split(":")[0]
    if "$" in name:
        return []
    if name in ("root", "0"):
        return [_mk("DS002", last.line, final, "마지막 USER 가 root 입니다")]
    return []


_URL = re.compile(r"^(?:https?|ftp)://|^git@|^git://", re.I)
_TAR = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar.zst")


def rule_ds003(df: Dockerfile) -> list[Finding]:
    out = []
    for ins in df.instructions:
        if ins.cmd != "ADD":
            continue
        flags, toks = file_args(ins.args)
        if len(toks) < 2:
            continue
        checksum = any(f.startswith("--checksum") for f in flags)
        has_url = has_plain = False
        # 마지막 토큰은 복사 목적지다. 원격 출처 판단은 원본 인자에만 적용한다.
        for src in toks[:-1]:
            if _URL.match(src):
                has_url = True
            elif not src.lower().endswith(_TAR):
                has_plain = True
        if has_url and not checksum:
            out.append(_mk("DS003", ins.line, ins.stage,
                           "ADD 로 원격 URL 을 내려받습니다(URL 은 출력하지 않음)", "MEDIUM"))
        elif has_plain:
            out.append(_mk("DS003", ins.line, ins.stage, "단순 파일 복사에 ADD 대신 COPY 를 권장합니다"))
    return out


def _apt_rules(df: Dockerfile) -> list[Finding]:
    out = []
    for ins in df.instructions:
        if ins.cmd != "RUN":
            continue
        installs = [c for c in shell_commands(ins.args) if _apt_install(c) is not None]
        if not installs:
            continue
        # 설치와 캐시 정리가 한 RUN에 있어야 캐시 파일이 이전 이미지 계층에 남지 않는다.
        if "/var/lib/apt/lists" not in ins.args:
            out.append(_mk("DS004", ins.line, ins.stage,
                           "apt-get install 뒤에 같은 RUN 에서 apt 목록 캐시를 지우지 않습니다"))
        if not all("--no-install-recommends" in c for c in installs):
            out.append(_mk("DS005", ins.line, ins.stage,
                           "apt-get install 에 --no-install-recommends 가 없습니다"))
    return out


def rule_ds004(df: Dockerfile) -> list[Finding]:
    return [f for f in _apt_rules(df) if f.rule_id == "DS004"]


def rule_ds005(df: Dockerfile) -> list[Finding]:
    return [f for f in _apt_rules(df) if f.rule_id == "DS005"]


def rule_ds006(df: Dockerfile) -> list[Finding]:
    out = []
    for ins in df.instructions:
        if ins.cmd != "RUN":
            continue
        apt_unpinned: list[str] = []
        pip_unpinned: list[str] = []
        for c in shell_commands(ins.args):
            apt = _apt_install(c)
            if apt is not None:
                apt_unpinned += [p for p in apt
                                 if "=" not in p and not p.startswith(("$", ".", "/"))
                                 and not p.endswith(".deb")]
            pip = _pip_install(c)
            if pip is not None:
                pip_unpinned += [p for p in _pip_packages(pip)
                                 if not any(op in p for op in ("==", "@"))
                                 and not p.startswith(("$", ".", "/")) and "://" not in p
                                 and not p.endswith((".whl", ".tar.gz", ".zip"))]
        if apt_unpinned:
            out.append(_mk("DS006", ins.line, ins.stage,
                           f"버전이 고정되지 않은 apt 패키지 {len(apt_unpinned)}개: {_short(apt_unpinned)}"))
        if pip_unpinned:
            out.append(_mk("DS006", ins.line, ins.stage,
                           f"== 로 고정되지 않은 pip 패키지 {len(pip_unpinned)}개: {_short(pip_unpinned)}"))
    return out


_SECRET_KEY = re.compile(
    r"PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CREDENTIAL", re.I)


def rule_ds007(df: Dockerfile) -> list[Finding]:
    out = []
    for ins in df.instructions:
        if ins.cmd not in ("ENV", "ARG"):
            continue
        # 키와 줄 위치만 결과에 남긴다. 비밀로 추정한 값 자체를 리포트에 넣지 않는다.
        for key, value in parse_kv(ins.args):
            if not _SECRET_KEY.search(key) or key.upper().endswith(("_FILE", "_PATH")):
                continue
            v = value.strip()
            if not v or v.startswith("$"):
                continue
            out.append(_mk("DS007", ins.line, ins.stage,
                           f"비밀로 보이는 {ins.cmd} 키 {key} 에 값이 박혀 있습니다(값은 출력하지 않음)"))
    return out


# 상속된 상태점검도 확인하지만, 마지막 HEALTHCHECK NONE은 이전 설정을 명시적으로 비활성화한다.
def rule_ds008(df: Dockerfile) -> list[Finding]:
    final = len(df.stages) - 1
    hcs = [i for i in _chain(df, final) if i.cmd == "HEALTHCHECK"]
    if hcs and hcs[-1].args.upper().split()[:1] != ["NONE"]:
        return []
    return [_mk("DS008", df.stages[final].line, final, "최종 스테이지에 유효한 HEALTHCHECK 가 없습니다")]


def rule_ds009(df: Dockerfile) -> list[Finding]:
    out = []
    run: list[Instruction] = []

    def flush() -> None:
        if len(run) >= CONSECUTIVE_RUN_THRESHOLD:
            out.append(_mk("DS009", run[0].line, run[0].stage,
                           f"RUN 이 {len(run)}개 연속입니다(기준 {CONSECUTIVE_RUN_THRESHOLD}개 이상)"))

    for ins in df.instructions:
        if ins.cmd == "RUN" and (not run or run[-1].stage == ins.stage):
            run.append(ins)
        else:
            flush()
            run = [ins] if ins.cmd == "RUN" else []
    # 파일 끝에 도달해도 누적된 RUN 묶음은 판정해야 한다. 마지막 연속 구간을 누락하지 않는다.
    flush()
    return out


def rule_ds010(df: Dockerfile) -> list[Finding]:
    out = []
    for st in df.stages:
        # 전체 컨텍스트 COPY가 의존성 설치보다 앞서면 일반 소스 변경으로 설치 계층도 다시 계산된다.
        first_copy: Instruction | None = None
        for ins in df.by_stage.get(st.index, []):
            if ins.cmd == "COPY":
                flags, toks = file_args(ins.args)
                if (first_copy is None and len(toks) >= 2
                        and not any(f.startswith("--from") for f in flags)
                        and any(s in (".", "./") for s in toks[:-1])):
                    first_copy = ins
            elif ins.cmd == "RUN" and first_copy is not None:
                if any(_is_dep_install(c) for c in shell_commands(ins.args)):
                    out.append(_mk("DS010", first_copy.line, st.index,
                                   "의존성 설치(RUN) 전에 COPY . 로 전체 소스를 복사해 설치 캐시가 자주 무효화됩니다"))
                    break
    return out


def rule_ds011(df: Dockerfile) -> list[Finding]:
    out = []
    for ins in df.instructions:
        if ins.cmd != "EXPOSE":
            continue
        for tok in ins.args.split():
            port = tok.split("/")[0]
            hit = False
            if port.isdigit():
                hit = int(port) == 22
            else:
                m = re.fullmatch(r"(\d+)-(\d+)", port)
                if m:
                    hit = int(m.group(1)) <= 22 <= int(m.group(2))
            if hit:
                out.append(_mk("DS011", ins.line, ins.stage, "EXPOSE 가 SSH 포트(22)를 포함합니다"))
                break
    return out


RULES = [rule_ds001, rule_ds002, rule_ds003, rule_ds004, rule_ds005, rule_ds006,
         rule_ds007, rule_ds008, rule_ds009, rule_ds010, rule_ds011]


# 규칙은 모두 동일한 파싱 결과를 읽는다. 출력 순서는 원본 행과 규칙 ID로 고정한다.
def run_rules(df: Dockerfile) -> list[Finding]:
    findings: list[Finding] = []
    for rule in RULES:
        findings.extend(rule(df))
    return sorted(findings, key=lambda f: (f.line, f.rule_id))
