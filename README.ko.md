# KODA Security MCP

[English](README.md) · [설치 없이 예제 보기](https://jhny-kor.github.io/KODA-MCP/#ko) · [GitHub Marketplace](https://github.com/marketplace/actions/koda-security-review) · [PyPI](https://pypi.org/project/koda-mcp-security/) · [릴리스](https://github.com/jhny-kor/KODA-MCP/releases) · [폐쇄망 빠른 설치](docs/AIRGAP-QUICKSTART.ko.md)

내 프로젝트의 코드를 검사하고 수정 전후를 비교해 보안 보고서를 만듭니다. AI 개발 도구, 터미널, GitHub PR과 폐쇄망 Open WebUI에서 같은 검사 엔진을 사용합니다.

**폐쇄망에서 사용 중이라면** [Open WebUI 설치 절차](#폐쇄망-설치-040)로 바로 이동하세요. 아래 PyPI 패키지와 공개 Docker 이미지는 로컬 실행용입니다.

[![Flask 디버그 설정 변경 전후의 실제 검사 예제](examples/reports/review-ko.gif)](https://jhny-kor.github.io/KODA-MCP/#ko)

## 바로 시작하기

[uv](https://docs.astral.sh/uv/getting-started/installation/)를 설치한 뒤 본인이 관리하는 프로젝트 폴더에서 아래 명령을 실행하세요. 처음 실행할 때 PyPI에서 KODA와 의존성을 내려받습니다. 검사는 API 키나 AI 모델 없이 내 컴퓨터에서 실행됩니다. 폴더 검사에는 Git에서 무시한 파일도 포함될 수 있습니다.

```sh
uvx --from koda-mcp-security==0.4.0.post1 koda scan .
```

자주 사용한다면 아래 명령으로 CLI와 MCP 서버를 함께 설치하세요.

```sh
uv tool install koda-mcp-security==0.4.0.post1
koda --version
koda-mcp-security --version
```

[PyPI 배포본 `0.4.0.post1`](https://pypi.org/project/koda-mcp-security/0.4.0.post1/)은 패키지 설명과 링크를 수정했습니다. CLI와 MCP 서버는 모두 실행 버전 `0.4.0`을 표시합니다. 기존 `0.4.0` 설치를 유지해도 됩니다. [GitHub 릴리스](https://github.com/jhny-kor/KODA-MCP/releases/tag/v0.4.0)와 Action은 `v0.4.0`, 공개 Docker 이미지와 폐쇄망 번들은 `0.4.0`을 사용합니다.

Python 3.10 이상 가상 환경에서는 `python -m pip install koda-mcp-security==0.4.0.post1`으로도 설치할 수 있습니다. 로컬 파일 검사는 Linux와 macOS를 지원합니다. Windows에서는 WSL이나 [Linux 컨테이너](#docker로-로컬-실행)를 사용하세요.

GitHub 릴리스 태그에서 직접 실행하려면 `uvx --from git+https://github.com/jhny-kor/KODA-MCP.git@v0.4.0 koda scan .`을 사용하세요.

## AI 개발 도구에 연결하기

uv를 설치했다면 사용하는 도구에 맞는 명령 하나를 실행하세요. **Codex**는 사용자 설정에 서버를 등록합니다.

```sh
codex mcp add koda -- uvx koda-mcp-security@0.4.0.post1
```

**Claude Code**는 현재 프로젝트에서 나만 사용하는 서버로 등록합니다.

```sh
claude mcp add --scope local --transport stdio koda -- uvx koda-mcp-security@0.4.0.post1
```

설정 파일을 직접 편집할 때는 아래 예제의 `koda` 항목만 추가하세요. Claude Code에서 프로젝트가 공유하는 `.mcp.json`을 쓰면 처음 연결할 때 승인이 필요합니다. KODA를 이미 설치했다면 명령을 `koda-mcp-security`로 바꾸고 인수를 비워도 됩니다.

| 도구 | 설정 예제 | 참고 문서 |
| --- | --- | --- |
| Codex | [`~/.codex/config.toml`](examples/codex/config.toml) | [Codex MCP](https://developers.openai.com/codex/mcp) |
| Claude Code | [`.mcp.json`](examples/claude-code/mcp.json) | [Claude Code MCP](https://code.claude.com/docs/en/mcp) |
| Cursor | [`.cursor/mcp.json`](examples/cursor/mcp.json) | [Cursor MCP](https://cursor.com/docs/context/mcp) |
| VS Code | [`.vscode/mcp.json`](examples/vscode/mcp.json) | [VS Code MCP](https://code.visualstudio.com/docs/agents/run/manage-mcp-servers) |
| Open WebUI | [관리자 화면에서 기존 HTTP 서버 등록](examples/open-webui/README.md) | [폐쇄망 연결](#open-webui-연결) |

로컬 MCP는 포트를 열지 않고 표준 입출력으로 통신합니다. 터미널에서 직접 실행하면 요청을 기다립니다. [기본 도구 5개](#http-도구와-단일-검사)는 클라이언트가 보낸 텍스트와 메타데이터만 사용합니다. Open WebUI의 첨부 파일을 가져오는 도구는 HTTP에서만 제공합니다.

> 수정 전과 후의 app.py 전체 내용을 KODA로 비교해 줘. 검사하지 못한 범위를 설명하고 HTML 보고서 두 파일도 만들어 줘.

폴더를 직접 읽게 하려면 신뢰하는 클라이언트의 서버 인수 끝에 `"--root", "/내/프로젝트/절대경로"`를 추가하세요. 실제 프로젝트 경로를 지정해야 합니다. 홈 디렉터리와 파일시스템 루트는 지정할 수 없습니다.

이때만 여섯 번째 도구 `koda_scan_local`이 활성화됩니다. `target`에 프로젝트 안의 파일·디렉터리·압축 파일을 상대 경로로 지정하세요. `{"target":".","git_diff":true}`는 HEAD와 비교해 바뀐 현재 파일만 검사합니다. 이 모드에서는 `target`이 `.`이어야 합니다. 임의의 기준 커밋과 전후 비교가 필요하면 아래 CLI를 사용하세요. HTTP에서는 로컬 경로를 받지 않습니다.

**공유 범위를 확인하세요.** 디렉터리 검사는 Git이 무시하는 파일도 읽을 수 있습니다. 결과에 파일명과 일부 마스킹된 코드가 포함될 수 있고, 연결한 AI 클라이언트가 모델 제공자에게 전달할 수 있습니다. 모델을 거치지 않고 확인하려면 CLI를 사용하세요.

## CLI와 GitHub Actions

```sh
koda preflight service/package.json
koda guidance '로그인과 세션 관리'
koda scan src --standard owasp-top-10-2025
koda scan source.zip --format html --output review.html
koda scan . --git-diff
koda compare --base HEAD --format markdown --output changes.md
koda scan . --standard all --format sarif --output results.sarif
```

`service/package.json`은 제출할 경로의 예시입니다. `preflight`는 파일을 열지 않고 상대 경로와 참고 파일 구성을 점검합니다. `guidance`는 작업 설명에 맞는 규칙과 권고를 보여 줍니다. 두 명령은 텍스트와 JSON으로 출력할 수 있습니다. `src`와 `source.zip`은 실제 검사할 경로로 바꿔 주세요.

- **파일·폴더** — `scan`은 경로를 생략하면 현재 폴더를 검사합니다. 링크, 의존성·빌드 디렉터리, 지원하지 않는 형식 등을 건너뜁니다. 압축 파일은 `.zip`, `.tar`, `.tar.gz`, `.tgz` 경로를 직접 지정하세요. 기본 압축 파일 한도는 64 MiB입니다. 로컬 검사는 파일당 512 KiB, 최대 2만 개의 검사 파일과 120초의 시간 한도를 적용합니다. [건너뛴 파일과 집계 한도](#저장소-전체-검사)를 확인하세요.
- **Git** — Git을 설치한 뒤 자체 `.git` 디렉터리가 있는 신뢰할 수 있는 저장소 루트에서 실행하세요. `scan . --git-diff`는 바뀐 현재 파일을 검사하고, `compare`는 변경 전후를 각각 검사합니다. 기본 기준은 HEAD이며 `--git-diff HEAD~1`이나 `--base HEAD~1`로 바꿀 수 있습니다. 작업 폴더의 원본 바이트를 기준 커밋과 비교하며 Git이 무시하지 않는 새 파일도 포함합니다. 원격에서 내려받거나 프로젝트 필터를 실행하지 않습니다. 삭제만으로 발견사항이 해결됐다고 판단하지 않습니다.
- **보고서** — `scan`과 `compare`는 `text`(기본), `json`, `html`, `markdown`, `sarif`를 지원합니다. `--output`을 생략하면 표준 출력으로 보냅니다. `--markdown-output summary.md`를 추가하면 같은 검사에서 별도 요약도 저장합니다. JSON은 마스킹된 코드와 근거를 포함할 수 있습니다. CLI의 HTML은 한 파일이며 SARIF 2.1.0에는 현재 반환된 발견사항만 들어갑니다. `--max-findings`는 각 버전의 상세 결과를 1~200건으로 제한하며 기본값은 50입니다.

`--fail-on`에는 `never`(기본), `info`, `low`, `medium`, `high`, `critical` 중 하나를 지정합니다.

| 종료 코드 | 의미 |
| --- | --- |
| `0` | 기본값 `--fail-on never`에서는 발견사항이 있어도 정상 종료합니다. 변경 없음도 포함합니다. 비교 대상이 제외 폴더나 미지원 형식뿐이면 `outside_review_scope`와 미평가 상태를 표시하고 기본값에서 0을 반환합니다. |
| `1` | `--fail-on high`처럼 지정한 심각도 이상의 현재 발견사항이 있습니다. 비교에서는 잔존 항목도 포함하고 `unverified`는 제외합니다. |
| `2` | 잘못된 입력, 평가 실패 또는 출력 오류입니다. 심각도 기준을 지정한 경우 범위 밖 변경만 있는 비교나 기준에 해당하는 발견 없이 중단된 검사도 2를 반환합니다. |

Marketplace 페이지에서 **Use latest version**을 누르면 설치용 YAML을 복사할 수 있습니다.

PR 검사는 [예제 워크플로](examples/github-actions/koda.yml)를 `.github/workflows/koda.yml`에 복사하세요. 예제는 `jhny-kor/KODA-MCP@v0.4.0`으로 PR 기준 커밋과 체크아웃한 파일을 비교합니다. 작업 요약에 Markdown을 표시하고 SARIF를 아티팩트로 보관합니다. GitHub 코드 검사 화면으로 전송하려면 별도 단계가 필요합니다. 기준 커밋이 로컬에 있도록 예제의 `fetch-depth: 0`을 유지하세요. 자세한 옵션은 [배포 및 Action 설정](docs/PUBLISHING.md)을 참고하세요.

## Docker로 로컬 실행

[공개 이미지](https://github.com/jhny-kor/KODA-MCP/pkgs/container/koda-mcp)는 Linux amd64와 arm64를 지원합니다. 아래 명령은 처음 실행할 때 이미지를 내려받고 로컬 MCP 서버를 시작합니다. 클라이언트가 표준 입출력으로 연결할 수 있도록 `-i`만 사용하고 TTY는 할당하지 않습니다. 기본 서버는 호스트 폴더를 읽지 않습니다.

```sh
docker run --rm -i --network none --read-only --tmpfs /tmp ghcr.io/jhny-kor/koda-mcp:0.4.0
```

CLI로 검사하려면 일반 사용자 계정으로 프로젝트 루트에서 아래 명령을 실행하세요. 현재 폴더만 읽기 전용으로 연결합니다. Git 검사는 저장소 소유자와 동일한 UID·GID로 실행하고 `scan .`을 `compare --base HEAD`로 바꾸세요.

```sh
docker run --rm --network none --read-only --tmpfs /tmp \
  --user "$(id -u):$(id -g)" -v "$PWD:/workspace:ro" \
  --entrypoint koda ghcr.io/jhny-kor/koda-mcp:0.4.0 scan .
```

## 폐쇄망 Open WebUI

폐쇄망에서는 전용 Linux amd64 번들의 HTTP 서버를 사용합니다. 검사 서버는 개발자 PC 경로나 원격 Git 저장소를 열지 않습니다. 텍스트 검사에는 클라이언트가 보낸 전체 파일을 사용하며 참고 파일은 문맥으로만 사용합니다. 기본 KODA 서비스 토큰으로는 공통 도구 5개를 사용할 수 있습니다. 여섯 번째 도구는 Open WebUI에서 인증된 사용자가 직접 올린 파일만 가져옵니다. [첨부 검사에 필요한 설정](#저장소-전체-검사)을 확인하세요.

## Open WebUI 요청 처리 흐름

아래 그림은 클라이언트가 전체 텍스트를 제출하는 단일 검사 경로입니다. 그림의 크기 한도는 전체 파일 내용 기준 5 MiB입니다. 저장소 압축 파일은 별도 경로로 읽고 여러 묶음으로 나누어 검사합니다.

![KODA-MCP에서 제출한 텍스트 파일의 인증, 검사, 정리 및 오류 처리 흐름](docs/koda-mcp-flow.png)

서버는 인증 설정을 읽기 전에 워커 템플릿을 준비하고 검사마다 새 프로세스를 시작합니다. 인증에 실패하면 HTTP 요청을 거부합니다. 단일 검사에서 입력을 거부하거나 대기 시간 내에 실행 자리를 얻지 못하거나 검사가 시간 초과로 끝나면 `coverage_status=not_evaluated`입니다. 동시에 처리할 수 있는 검사 수와 대기 시간은 [비교·보고서 API](#수정-전후-비교점검-보고서-api)에 설명했습니다.

확대·검색·단계별 보기가 가능한 대화형 버전은 [`docs/koda-mcp-flow.html`](docs/koda-mcp-flow.html)이며, 원본 명세는 [`docs/koda-mcp-flow.workflow.json`](docs/koda-mcp-flow.workflow.json)입니다.

## 폐쇄망 설치 (0.4.0)

폐쇄망 반입·설치는 [한 번에 설치하기](docs/AIRGAP-QUICKSTART.ko.md)를 먼저 따릅니다. Linux amd64 Docker 호스트의 빈 작업 폴더에 번들과 체크섬 파일을 함께 옮기세요. 별도 경로로 승인받은 해시와 대조한 뒤 두 파일이 있는 폴더에서 실행합니다.

```bash
sha256sum -c koda-mcp-security-0.4.0-linux-amd64.tar.gz.sha256 && \
  tar -xzf koda-mcp-security-0.4.0-linux-amd64.tar.gz && \
  cd koda-mcp-security-0.4.0-linux-amd64 && \
  ./install.sh --persist-openwebui
```

Docker Engine·Compose v2·Open WebUI와 모델을 미리 준비하세요. 설치할 때 브라우저에서 쓰는 실제 Open WebUI HTTPS Origin을 입력합니다. 실행 중인 Open WebUI 컨테이너를 하나로 식별할 수 없으면 `--openwebui-container 실제이름`을 추가하세요. `--persist-openwebui`는 기존 Compose를 확인해 공유 내부 네트워크용 추가 설정을 만들고 **Open WebUI 서비스만 재생성**합니다. 채팅이 잠시 끊길 수 있습니다. 영구 연결을 위해 이후 재배포에는 생성된 `openwebui-compose.sh`를 사용하세요. Compose 메타데이터를 확인할 수 없어 수동 반영 대기로 끝나면 운영 설정에 직접 반영해야 합니다.

설치기는 이미지 적재, 설정 생성·권한 검증, KODA 기동, 상태·인증·여섯 도구 호출과 MCP Apps 리소스 조회를 점검합니다. 첨부 도구는 **공용 토큰으로 파일을 읽을 수 없는지** 확인합니다. 실제 사용자의 업로드 조회, 관리자 화면의 MCP 등록·권한 부여와 모델의 도구 호출은 [Open WebUI 연결](#open-webui-연결)에서 별도로 확인하세요.

기본 설치 위치는 `$HOME/koda-mcp/releases/0.4.0-<UTC시각>-<PID>`, 운영 설정은 각 릴리스의 `config/koda_mcp.json`입니다. 전용 원본 토큰은 `$HOME/koda-mcp/client-token.txt`(권한 `0600`)에 보관합니다. 설정 JSON에는 토큰 ID와 SHA-256 해시를 저장합니다. 설정 파일의 UID:GID는 `10001:10001`, 권한은 `0400`입니다. 기존 사용자 계정의 UID는 변경하지 않습니다.

설치·연결 검증이 성공하면 사용하지 않는 구 KODA 이미지·이전 릴리스·임시 복구 파일을 자동 정리합니다. 설치 경로에는 운영 파일만 복사하며 이미지 tar·wheelhouse·소스를 중복 보관하지 않습니다. 다른 컨테이너가 참조하는 자원은 보호하며 결과는 설치 루트의 `cleanup-result.json`에 남깁니다.

전체 빌드·설치·업그레이드·장애 조치는 [폐쇄망 운영 문서](deploy/README-airgap.ko.md), 기능 변경은 [0.4.0 릴리스 안내](docs/RELEASE-0.4.0.ko.md)를 따릅니다.

### 연결망에서 번들 만들기

직접 빌드할 때는 연결망에서 Git으로 복제한 깨끗한 저장소의 루트로 이동하세요. Python 3과 pip, Docker Engine·Compose v2, `docker save --platform` 지원, CycloneDX SBOM을 생성할 수 있는 `syft` 또는 `docker sbom`이 필요합니다. Linux amd64 이미지 실행 환경과 빈 출력 폴더를 준비합니다. 아래 예시는 [폐쇄망 운영 문서의 빌드 절차](deploy/README-airgap.ko.md#8-연결망에서-새-반입본-생성)와 같은 Nginx 이미지를 사용합니다.

```bash
docker pull --platform linux/amd64 "$(awk '$1 == "FROM" {print $2; exit}' deploy/Dockerfile)"
export KODA_PROXY_SOURCE_IMAGE=nginx@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce
docker pull --platform linux/amd64 "$KODA_PROXY_SOURCE_IMAGE"
python3 -m pip download --require-hashes -r requirements-linux-amd64-py312.lock \
  --dest wheelhouse --only-binary=:all: \
  --platform manylinux2014_x86_64 --platform any \
  --python-version 3.12 --implementation cp
WHEELHOUSE_DIR="$PWD/wheelhouse" scripts/build_airgap.sh dist
scripts/verify_airgap.sh dist/koda-mcp-security-0.4.0-linux-amd64.tar.gz
```

번들은 KODA와 프록시 이미지, 설치·패치·진단 스크립트, Compose·Nginx 예시, 문서, 소스, wheelhouse, lock·wheel 해시, 이미지별 SBOM, 라이선스 고지와 내부 `SHA256SUMS`를 포함합니다. 폐쇄망에서는 저장소 복제·이미지 빌드·pip 설치·레지스트리 접근이 필요 없습니다. 외부 통신 차단은 내부 Docker 네트워크와 운영망 정책으로 유지합니다.

## 개발 환경에서 테스트

연결망의 프로젝트 루트에서 가상 환경에 개발용으로 설치한 뒤 실행합니다.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
.venv/bin/python -m compileall -q src
```

폐쇄망 운영 이미지는 `mcp==2.0.0`을 포함한 Python 3.12 Linux amd64 wheelhouse로 오프라인 빌드합니다. 전체 입력·응답 계약은 [SPEC.md](SPEC.md)를 참고하세요.

## 검사 기준과 결과 해석

`execution_status=completed`는 요청한 검사가 끝났다는 뜻이고, `coverage_status=partial`은 평가한 범위가 제한적이라는 뜻입니다. 발견사항이 없어도 런타임 안전성, 의존성 CVE, 공식 표준 준수 여부는 따로 확인해야 합니다. `not_evaluated`는 미평가로 처리하세요. `confirmed`도 제출한 파일 안에서 근거를 확인했다는 의미입니다.

기본 기준은 `sw-dev-security-49`입니다. 다른 기준으로 `cwe-top-25-2025`, `owasp-top-10-2025`, `owasp-asvs-5`, `owasp-proactive-controls`, `sw-dev-security-7-types`, `kisa-secure-coding-guide`를 선택할 수 있습니다. 실제 검사 응답의 `selected_standard`가 적용 기준입니다. 단일 기준을 선택하면 그 기준과 연결되지 않은 규칙이 제외됩니다. `all`은 탐지한 발견사항을 기준에 따라 걸러내지 않습니다.

권고와 발견사항의 `criteria`에는 기준 ID·항목명·분류·CWE가 포함됩니다. `direct_control`은 탐지 규칙에 직접 연결된 소프트웨어 개발보안 49 항목이고, `related_category`는 관련 범주입니다. 단일 기준 모드에서는 선택한 기준을 우선해 규칙당 최대 5개를 보여 주며 `criteria_truncated=true`이면 생략된 매핑이 있습니다. `all`은 반환된 각 발견사항에 모든 지원 매핑을 붙입니다. 파일 수와 발견사항 수 등의 한도는 그대로 적용됩니다. 상세 응답의 `standard_references`에는 판본·발행기관·원문 URL이 있습니다.

줄 단위 발견사항은 각 줄을 별도로 표시하고 `start_line`, `end_line`, `redacted_snippet`, `reason`을 함께 반환합니다. 파일 자체에 대한 발견사항에는 줄 번호나 코드 조각이 없을 수 있습니다. 알려진 패턴과 일치하는 비밀값은 `<redacted>`로 가립니다. 공유 전에는 파일명과 코드 조각에 민감한 내용이 남았는지 확인하세요. 한 줄이 UTF-8 기준 2,000바이트를 초과하면 해당 파일은 검사에서 제외되고 `line_length_limit`으로 표시됩니다.

## HTTP 도구와 단일 검사

아래 표에서 처음 5개 도구는 로컬 stdio와 공통입니다. 마지막 도구만 Open WebUI용 HTTP 서버에서 제공합니다.

| 도구 | 사용 시점 |
| --- | --- |
| `koda_preflight` | 원문을 보내기 전에 제출할 경로·크기·검사 범위·참고 파일 확인 |
| `koda_get_security_guidance` | 작업에 관련된 보안 규칙과 기준 조회 |
| `koda_scan_changed_files` | 제출한 전체 텍스트의 부분 정적 검사 |
| `koda_compare_changed_files` | 수정 전후 전체 파일을 새로 검사하고 결과 비교 |
| `koda_generate_security_report` | 수정 전후를 새로 검사하고 비교 결과와 보고서 본문 받기 |
| `koda_scan_uploaded_archive` | 본인이 Open WebUI에 올린 저장소 압축 파일이나 지정한 단일 텍스트 파일 검사 |

### 저장소 전체 검사

Open WebUI용 `koda_scan_uploaded_archive`는 호출한 사용자의 인증으로 `/api/v1/files/{id}/content`에서 파일을 직접 받습니다. 먼저 [사용자 인증 설정](deploy/README-airgap.ko.md#34-open-webui-사용자-인증)에 따라 KODA가 접근할 수 있는 Open WebUI 서버 주소를 지정하세요. 이 주소로 사용자의 인증 정보가 전달되므로 신뢰할 수 있는 서버만 등록하세요.

- 같은 호스트에서 프록시 없이 운영하면 설치 후 `current/config/koda_mcp.json`에 `openwebui_api_keys`의 `url`과 `allowed_roles`를 추가하고 KODA를 재시작합니다.
- HTTPS 프록시도 설치한다면 번들의 `patch.sh`에 `--fqdn`, `--tls-cert`, `--tls-key`와 함께 `--openwebui-url http://open-webui:8080`을 지정합니다. `--openwebui-url`은 패치 전용입니다. `install.sh`의 `--origin`은 브라우저의 HTTPS 출처를 허용합니다.

채팅에서는 `Session` 인증을 사용하세요. 개인 클라이언트에서는 허용된 사용자 본인의 Open WebUI API 키(`sk-`로 시작)도 사용할 수 있습니다. KODA 공용 토큰으로 호출하면 `user_credential_required`를 반환합니다. 관리자가 타인의 파일을 지정해도 `archive_not_found`입니다.

**채팅의 첨부 파일은 MCP 도구로 자동 전달되지 않습니다.** KODA가 파일 원문을 받으려면 Open WebUI에 해당 파일이 저장되어 있어야 합니다. 설치 버전과 정책에 따라 첨부 허용 형식·용량, 텍스트 추출, 모델에 전달되는 내용과 파일 ID 노출 여부가 달라질 수 있습니다. 실제 환경에서 민감한 내용이 없는 작은 파일로 확인하세요. [Open WebUI의 MCP 인수 전달 방식](https://docs.openwebui.com/features/tools/mcp/#what-an-mcp-tool-receives)

- 가능한 경우 정확한 `file_id`를 지정하세요. 지원하는 단일 텍스트 파일도 ID로 지정하면 `archive.format=single_file`로 검사합니다. ID가 없으면 `file_name` 패턴으로 검색하고, 이름도 생략하면 `*.zip`, `*.tar.gz`, `*.tgz`, `*.tar`를 검색합니다. 패턴별로 최대 5쪽(쪽당 1,000건 요청)을 조회합니다. 조회된 본인 파일 중 가장 최근 파일을 선택하므로 **다른 채팅의 파일이 선택될 수 있습니다.** 응답의 `archive.name`, `archive.file_id`, `archive.created_at`을 확인하세요. `path_prefix`로 내부 폴더를 제한할 수 있습니다.
- 별도 프로세스에서 압축을 메모리로 읽고, 검증한 파일 묶음만 임시 검사 폴더에 씁니다. Linux에서는 읽기 프로세스의 주소 공간을 448 MiB로 제한하도록 설정합니다. 링크, 상위 경로(`..`), `node_modules`·`vendor`·`dist`·`build`·`.git` 등 제외 폴더, 512 KiB 초과 파일, 미지원 형식 등은 `files_skipped`에 사유별로 집계합니다. 일부 바이너리 키 파일은 파일명만 점검합니다.
- 압축 파일은 기본 64 MiB(`KODA_MCP_MAX_ARCHIVE_MB`로 1~128 MiB 설정), 항목 10만 개, ZIP 중앙 디렉터리 32 MiB, 검사 파일 2만 개, 압축 해제량 1 GiB로 제한합니다. HTTP 도구의 시간 예산은 `total_timeout_seconds`로 10~140초를 지정할 수 있고 기본값은 120초입니다. 검사 전 용량 초과나 읽기 실패는 `rejected`가 될 수 있습니다. 시간·파일 수 한도, 일부 묶음 실패 등으로 중단되면 `execution_status=partial`과 `coverage_gaps`를 확인하세요.
- 서버 프로세스당 압축 검사 한 건만 실행하며 동시 요청에는 `busy`를 반환합니다. 묶음별로 일반 검사 자리를 사용하므로 다른 요청도 사이에 처리할 수 있습니다. 결과에는 처리한 묶음의 발견 수(`findings_total`), 심각도·규칙별 집계, 발견이 많은 파일과 상위 `max_findings`건(기본 50, 0~200)이 포함됩니다. 미평가 내역은 `unevaluated_file_count`로 집계하고 목록은 최대 100개를 표시합니다.
- `findings_total_is_lower_bound=true`이면 묶음별 한도로 일부 발견사항이 집계에서 빠졌으므로 표시 수는 최솟값입니다. `findings_truncated=true`이면 상세 목록이 집계 건수보다 짧습니다. 첨부 검사의 `detail=summary` 또는 `max_findings=0`은 상세 목록을 비우고 집계와 파일 메타데이터를 남깁니다. 첨부 결과에는 `details_omitted` 필드가 없습니다.

### 텍스트 제출과 단일 검사

`koda_preflight`에는 `files`, 선택적인 `context_files`를 각각 `{path, size_bytes?}` 목록으로 보냅니다. 예를 들어 `{"files":[{"path":"service/package.json"}]}`을 보내면, 같은 디렉터리의 잠금 파일이 제출 목록에 없을 때 참고 파일 후보를 안내합니다. `ready`는 제출한 메타데이터가 경로·파일 수·신고한 크기 한도에 맞는다는 뜻입니다. 원문을 받지 않으므로 워커를 실행하지 않고 실제 크기·줄 길이·내용을 확인하지 않습니다. 결과의 검사 상태는 `coverage_status=not_evaluated`입니다. 잠금 파일 안내는 제출 목록에 한하며 저장소의 실제 유무를 확인하지 않습니다.

실제 단일 검사는 `files`와 선택적인 `context_files`에 `{path, content}`로 상대 경로와 전체 텍스트를 보냅니다. 대상은 1개 이상, 참고 파일과 합쳐 최대 20개입니다. UTF-8 기준 파일당 512 KiB, 내용 합계 5 MiB까지 허용합니다. HTTP 요청 본문은 JSON 인코딩 후 8 MiB까지입니다. 한 번의 워커 검사에서 최대 200건을 반환하며, 결과가 잘렸다면 표시한 건수는 전체 발견 수의 하한입니다.

기본 `detail=full`은 발견사항과 근거를 반환합니다. `detail=summary`는 `details_omitted=true`로 표시하고 발견사항과 코드 조각을 생략합니다. 반환 건수, 심각도·확인 상태별 건수, 검사 상태, 범위 제한, 잘림 여부, 엔진 정보를 남깁니다. 미평가 시 `findings_count`는 `null`입니다. `next_action`의 `code`와 `message`는 재시도, 범위 조정, 상세 요청 등 다음 조치를 안내합니다.

상세 발견사항의 `evidence_status=observed`와 `evidence_trace`는 제출한 파일에서 관찰한 위치나 설정을 나타냅니다. 예를 들어 `app.run(debug=True)`가 발견된 줄은 `matched_setting`으로 표시합니다. 잠금 파일이 제출되지 않은 경우 근거는 제출 목록에 한합니다. 근거를 만들 수 없으면 `unavailable`로 반환합니다. 이 관찰만으로 함수 간 흐름, 런타임 동작 또는 실제 악용 가능성을 확인할 수 없습니다.

## 수정 전후 비교·점검 보고서 API

`koda_compare_changed_files`는 클라이언트가 전달한 수정 전·후 전체 파일 내용을 각각 새로 검사하고 발견사항을 비교합니다. `koda_generate_security_report`는 같은 입력을 **독립적으로 다시 검사**한 뒤 Markdown 또는 HTML 보고서 본문을 응답 문자열로 반환합니다. 보고서 파일은 서버 디스크에 저장하지 않습니다.

두 도구 모두 `before_files`, `after_files`, 선택적인 `standard`를 받습니다. 각 버전은 검사 대상 1개 이상이며 검사 대상과 참고 파일을 합쳐 최대 20개, 파일당 UTF-8 512 KiB 이하입니다. 두 버전의 검사 대상·참고 파일 내용 합계는 5 MiB 이하입니다. 상대 경로와 전체 텍스트를 보내며 Git diff나 삭제 표시를 보내지 않습니다. 서버는 저장소·GitLab에 접근하지 않고 이전 결과·원본 소스를 보관하지 않습니다. 요청별 검사에만 임시 파일을 사용하며 각 검사 후 삭제합니다.

아래 예제는 MCP `tools/call`의 `params`에 넣을 값입니다.

```json
{
  "name": "koda_compare_changed_files",
  "arguments": {
    "before_files": [{"path": "app.py", "content": "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n"}],
    "after_files": [{"path": "app.py", "content": "from flask import Flask\napp = Flask(__name__)\napp.run(debug=False)\n"}],
    "standard": "sw-dev-security-49"
  }
}
```

응답은 `before`, `after` 원본 검사 결과, `before_files`, `after_files`의 경로·내용 SHA-256·바이트 수, `changes`, 상태별 `counts`, `comparison_status`, `comparison_gaps`를 포함합니다. 정상 파일도 파일 목록에 포함하며 원본 내용은 결과에 저장하지 않습니다. 다음 상태를 구분하며 미탐지를 해결로 단정하지 않습니다.

| `changes[].status` | 의미 |
| --- | --- |
| `new` | 같은 파일 범위에서 수정 후 새로 탐지 |
| `persistent` | 대응하는 발견사항이 같은 경로·줄에서 다시 탐지 |
| `moved` | 대응하는 발견사항이 다른 줄이나 명시적으로 연결한 새 경로에서 다시 탐지 |
| `not_detected` | 같은 파일을 재검사했으나 이번 결과에서는 미탐지. 해결·안전의 증명은 아님 |
| `needs_review` | 반복·변경된 코드 등으로 항목 대응 관계를 확정할 수 없어 검토 필요 |
| `incomparable` | 검사 실패·결과 잘림·파일 범위 변경·미검사 등으로 비교 불가 |

`comparison_status=completed`도 부분 정적 검사 결과의 비교가 완료됐다는 의미입니다. `partial`은 일부 경로·검사 종류 또는 항목 대응이 불확실하지만 평가 가능한 항목은 비교했다는 뜻입니다. 예를 들어 코드 분석만 미지원인 파일의 비밀값 검사 결과는 비교할 수 있습니다. `comparison_status=incomparable`이면 `comparison_gaps`와 양쪽 검사의 `execution_status`, `coverage_gaps`, `unevaluated_files`를 반드시 확인합니다. 파일 경로가 한쪽에서 빠진 경우 삭제·해결로 추정하지 않습니다. 각 발견사항의 기준, 마스킹 문제 코드, 탐지 이유와 권고조치는 양쪽 검사 결과에 보존됩니다.

보고서는 같은 `arguments`에 `format`을 추가하고 도구 이름을 바꿔 요청합니다. `format` 기본값은 `markdown`이며 `html`도 지원합니다.

```json
{
  "name": "koda_generate_security_report",
  "arguments": {
    "before_files": [{"path": "app.py", "content": "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n"}],
    "after_files": [{"path": "app.py", "content": "from flask import Flask\napp = Flask(__name__)\napp.run(debug=False)\n"}],
    "standard": "sw-dev-security-49",
    "format": "html"
  }
}
```

보고서 응답의 `comparison`에는 구조화된 비교 결과, `media_type`에는 `text/markdown` 또는 `text/html`이 들어갑니다. `report_status=ready`일 때 Markdown은 `report` 하나에 담깁니다. HTML은 아래 두 응답 문자열을 **같은 폴더에 UTF-8로 저장**하세요.

| 본문 | 파일명 필드 | 저장할 이름 | 내용 |
| --- | --- | --- | --- |
| `report` | `report_filename` | `report.html` | 수정 후 반환된 발견사항 요약 |
| `report_detail` | `report_detail_filename` | `report-detail.html` | 상세 근거·권고·전후 비교·검사 한계 |

`report.html`을 열면 두 문서의 링크로 요약과 상세를 오갈 수 있습니다. `report_status=omitted`는 요약 요청으로 본문을 만들지 않은 상태입니다. HTML 두 파일 합계가 8 MiB를 넘거나, 구조화 결과와 텍스트 복제본을 합친 예상 전송량이 20 MiB에서 64 KiB를 뺀 한도를 넘으면 `too_large`로 본문을 생략합니다. 이때 상세 비교도 요약으로 바뀔 수 있습니다. 비교 상태와 범위를 확인하고 더 작은 범위로 다시 요청하세요.

비교·보고서는 양쪽 입력을 먼저 검증하고 하나의 실행 슬롯에서 두 검사를 **순차 실행**합니다. 짧은 대기는 기본 2초, 최대 10초이며 대기 요청은 최대 4건입니다. 자리가 나지 않으면 `busy`로 반환합니다. `total_timeout_seconds`는 검증·대기를 포함한 전체 검사 예산으로 기본·최대 120초이며 개별 검사는 최대 60초입니다. 예산 소진 또는 첫 검사 실패 시 다음 검사를 생략하고 `comparison_timeout` 또는 `comparison_aborted`를 표시합니다. 프로세스 종료·임시 파일 정리는 예산 이후에도 완료하며 보고서 렌더링 시간은 검사 예산과 별도입니다. 단일 검사도 같은 대기열에서 최대 2초 기다린 뒤 자리가 없으면 `busy`입니다. 동시에 실행하는 검사 수는 `KODA_MCP_MAX_CONCURRENT_SCANS`(1~4)이며 설치기는 Docker CPU가 2개 이상이면 CPU 2개·2건, 아니면 1개·1건으로 설정합니다. 클라이언트·HTTPS 프록시의 응답 대기 시간을 함께 확인해야 합니다. 배포 Nginx 예시의 `proxy_read_timeout`은 두 번의 검사와 정리 시간을 고려해 150초로 설정했습니다. 기존 운영 설정은 자동으로 변경되지 않으므로 적용 여부와 클라이언트 시간 제한을 확인합니다.

## 응답 크기·참고 파일·파일명 변경·계측

비교 도구는 `full`(기본), `summary`를 지원합니다. 보고서 도구의 세 모드는 응답 한도 안에서 다음과 같이 작동합니다.

| `detail` | `comparison` | 보고서 본문 |
| --- | --- | --- |
| `full` (기본) | 전후 검사·발견사항·변경 목록 전체 | Markdown 하나 또는 HTML 요약·상세 두 개 |
| `summary` | 상태·건수·기준·엔진·한계·파일 해시·성능 | `null` (렌더링 생략) |
| `report` | 요약 | Markdown 하나 또는 HTML 요약·상세 두 개 |

비교 요약은 `details_omitted=true`이며 발견사항과 코드 조각을 생략합니다. 보고서 도구에서는 `comparison.details_omitted`를 확인하세요. `detail=report`의 보고서 본문에는 마스킹된 코드가 들어갈 수 있습니다. 요약에도 미검사·오류·결과 잘림은 남으므로 탐지 0건으로 해석하지 마세요.

단일 검사에는 `context_files`, 비교·보고서에는 `before_context_files`, `after_context_files`로 참고 파일의 전체 내용을 전달합니다. 예를 들어 변경된 `package.json`의 기존 잠금 파일을 참고용으로 제공할 수 있습니다. 같은 버전 안에서 검사 대상과 참고 파일의 경로가 중복되면 입력을 거부합니다. 참고 파일 자체를 점검하려면 검사 대상에 넣어야 합니다.

파일명 변경은 `path_mappings`에 최대 20쌍까지 명시합니다. 양쪽에 실제로 제출한 검사 대상의 경로를 일대일로 연결합니다. 반복된 동일 코드는 주변 문맥으로 유일하게 연결할 수 있을 때만 대응하며, 불확실한 항목은 `needs_review`로 남습니다.

```json
{
  "name": "koda_compare_changed_files",
  "arguments": {
    "before_files": [{"path": "old.py", "content": "value = 1\n"}],
    "after_files": [{"path": "new.py", "content": "value = 1\n"}],
    "before_context_files": [{"path": "settings.json", "content": "{}"}],
    "after_context_files": [{"path": "settings.json", "content": "{}"}],
    "path_mappings": [{"before_path": "old.py", "after_path": "new.py"}],
    "detail": "summary",
    "queue_timeout_seconds": 2.0,
    "total_timeout_seconds": 120.0
  }
}
```

텍스트 검사의 `performance.phase_ms`에는 검증·임시 파일 쓰기·워커·결과 읽기·정리·전체 시간이 밀리초로 들어갑니다. `performance.files[].check_ms`는 검사 파일별 비밀값·의존성·설정·코드 검사 시간이며 `performance.peak_rss_bytes`는 해당 워커 프로세스 최대 RSS입니다. 워커가 실행되지 않았거나 계측을 반환하지 못한 경우 파일별 시간·RSS는 없을 수 있습니다. 비교의 `performance_ms`에는 대기·전후 검사·비교 시간을 기록합니다.

HTTP 요청 감사 로그에는 요청과 토큰의 식별자, 파일 수와 바이트 수, 실행·정리 상태, 심각도별 건수, 처리 시간과 확보한 계측 정보가 남습니다. 사용자 인증 시 `openwebui:<사용자 ID>`가 남고 첨부 검사는 파일 ID·SHA-256·크기·검사 파일 수도 기록할 수 있습니다. 원본 토큰·파일 경로·코드는 감사 로그에 남기지 않습니다.

MCP 보고서의 비교 부분에는 신규 high/critical 우선 요약, 심각도×변경 상태 표와 상세 이동 링크가 있습니다. 상태별 건수는 비교 레코드 수로, 대응이 모호한 경우 수정 전후 항목이 각각 별도 레코드가 될 수 있습니다.

## Open WebUI 연결

설치 후 관리자가 다음 순서로 등록합니다. [Open WebUI 공식 MCP 안내](https://docs.openwebui.com/features/tools/mcp/)와 [KODA 운영 문서](deploy/README-airgap.ko.md#4-open-webui-연결)에서 설정 예시와 진단 방법을 확인할 수 있습니다.

1. 관리자 **Settings → Integrations → Tools → Connectors → + → MCP**에서 **MCP (Streamable HTTP)**를 선택합니다. 버전에 따라 **External Tool Servers**로 표시됩니다. 연결 ID는 예를 들어 `koda`로 지정합니다.
2. **Open WebUI 서버에서 접속 가능한 주소**를 입력합니다. 공유 Docker 네트워크는 `http://koda-mcp:8766/mcp`, HTTPS 프록시는 `https://<KODA_FQDN>/mcp`를 사용합니다. 실제 호스트·포트와 인증서 신뢰 설정을 확인하고 URL에 쿼리나 토큰을 넣지 마세요.
3. 기본 설치는 **Bearer**를 선택하고 `client-token.txt`의 원본 토큰만 입력합니다. 첨부 검사는 [사용자 인증](#저장소-전체-검사)을 설정한 뒤 **Session**을 선택하고 키 입력란을 비웁니다. 공유 연결에는 개인 API 키를 넣지 마세요.
4. **Function Name Filter List**를 비우면 여섯 도구를 모두 표시합니다. 공용 토큰으로 사용할 수 있는 도구는 다섯 개입니다. **Access**에서 필요한 사용자·그룹에만 권한을 주고 **Verify Connection → Save**를 누릅니다.
5. 새 채팅에서 **+ → Tools**로 KODA를 켜고 도구 호출을 지원하는 모델을 선택합니다. 모델에는 도구 이름 앞에 연결 ID가 붙을 수 있습니다. [Open WebUI 도구 사용법](https://docs.openwebui.com/features/tools/)

먼저 위 [비교 예제](#수정-전후-비교점검-보고서-api)의 `before_files`를 `files`로 보내 `koda_scan_changed_files`를 호출하세요. 실제 도구 응답에 `execution_status=completed`, `received_file_count=1`, `config.debug-enabled`가 있는지 확인합니다. 첨부 검사는 Native 도구 호출과 Builtin Tools 설정을 확인한 뒤 본인 계정으로 같은 예제 파일 하나를 담은 ZIP을 올립니다. 모델에 첨부 ID가 제공되면 해당 ID로 검사하고 응답의 `archive.file_id`, `archive.name`, `files_scanned=1`을 대조하세요. [첨부 검사 확인 절차](deploy/README-airgap.ko.md#44-채팅에-첨부한-압축-파일-검사)

단일 검사·비교·보고서는 외부 자원을 읽지 않는 MCP Apps 결과 카드 `ui://koda/results.html`을 제공합니다. 카드와 파일 저장 기능은 호스트가 지원할 때 표시됩니다. 설치 대상 Open WebUI와 브라우저에서 카드 표시·저장 및 실제 모델 호출은 별도로 확인해야 합니다. 카드가 표시되지 않으면 구조화 결과와 텍스트 응답을 사용하고, HTML은 응답 본문을 위 두 파일로 직접 저장할 수 있습니다.
