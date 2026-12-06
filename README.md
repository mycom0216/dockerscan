# DockerScan

Dockerfile 모범사례 점검기. 도커 실행·네트워크 없이 **텍스트만으로** 보안·낭비 패턴을 찾는다. 외부 의존성 없음(Python 표준 라이브러리). 비밀값(ENV/ARG 값)과 ADD URL 은 리포트에 출력하지 않는다.

## 실행

저장소 루트에서 실행합니다. Python 표준 라이브러리만 필요하며 Docker는 필요 없습니다.

**Windows PowerShell**

```powershell
$env:PYTHONPATH = 'src'
python -m dockerscan check samples/01_good.Dockerfile
python -m dockerscan check samples/02_bad.Dockerfile --format json --fail-on high
```

**macOS / Linux**

```bash
PYTHONPATH=src python3 -m dockerscan check samples/01_good.Dockerfile
PYTHONPATH=src python3 -m dockerscan check samples/02_bad.Dockerfile --format json --fail-on high
```

첫 명령은 지적 사항이 없고 종료 코드가 0입니다. 두 번째는 문제가 있는 샘플이라 종료 코드가 1입니다. 테스트는 저장소 루트에서 `python -m unittest discover -s tests`로 실행합니다.

종료 코드: 0 정상 / 1 `--fail-on` 기준 이상 지적 / 2 입력 오류(읽기 실패, 비 UTF-8, FROM 없음)·사용법 오류.

## 규칙
| ID | 내용 | 심각도 |
|---|---|---|
| DS001 | 태그 없음/latest 베이스 이미지 | MEDIUM |
| DS002 | 최종 스테이지가 root 로 실행 | HIGH |
| DS003 | ADD 사용(URL 은 MEDIUM) | LOW |
| DS004 | apt 설치 후 같은 RUN 에서 캐시 미정리 | MEDIUM |
| DS005 | `--no-install-recommends` 누락 | LOW |
| DS006 | apt/pip 패키지 버전 미고정 | LOW |
| DS007 | 비밀로 보이는 ENV/ARG 값 | HIGH |
| DS008 | HEALTHCHECK 없음 | LOW |
| DS009 | RUN 3개 이상 연속 | LOW |
| DS010 | 의존성 설치 전 `COPY .` | MEDIUM |
| DS011 | EXPOSE 22 | MEDIUM |

## 구조
```
src/dockerscan/   parser · rules · report · cli
samples/          01_good · 02_bad · 03_mixed (모두 설명용 가짜 데이터)
tests/            test_dockerscan.py (83개)
docs/             요구사항 분석서·명세서, 개발일정표, 포트폴리오, 순서도, 데이터 정의서
```

## 현재 결과 (샘플, 회귀 방지용)
| 샘플 | 지적 |
|---|---|
| 01_good | 0건 |
| 02_bad | 14건 (HIGH 3 · MEDIUM 5 · LOW 6) |
| 03_mixed | 5건 (HIGH 1 · MEDIUM 2 · LOW 2) |

단위 테스트 83개 통과. 합성 20,000 인스트럭션 분석은 약 0.6초(1회 측정, 합성 데이터).

## 한계
휴리스틱이라 오탐·미탐이 있다. 쉘 해석은 근사이고, 변수 치환·히어독 본문·백틱 줄 연속은 해석하지 않는다. DS006 은 apt/pip 만 본다. 자세한 한계는 [포트폴리오](docs/04_포트폴리오.md) 참고.

문서는 [docs/](docs/) 참고: [분석서](docs/01_요구사항분석서.md) · [명세서](docs/02_요구사항명세서.md) · [일정표](docs/03_개발일정표.md) · [포트폴리오](docs/04_포트폴리오.md) · [순서도](docs/05_순서도.md) · [데이터 정의서](docs/06_데이터정의서.md)
