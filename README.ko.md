# KODA Security MCP

[English](README.md) · [설치 없이 예제 보기](https://jhny-kor.github.io/KODA-MCP/#ko) · [PyPI](https://pypi.org/project/koda-mcp-security/) · [릴리스](https://github.com/jhny-kor/KODA-MCP/releases) · [폐쇄망 빠른 설치](docs/AIRGAP-QUICKSTART.ko.md)

내 프로젝트의 코드를 검사하고 수정 전후를 비교해 보안 보고서를 만듭니다. AI 개발 도구, 터미널, GitHub PR과 폐쇄망 Open WebUI에서 같은 검사 엔진을 사용합니다.

[![Flask 디버그 설정 변경 전후의 실제 검사 예제](examples/reports/review-ko.gif)](https://jhny-kor.github.io/KODA-MCP/#ko)

## 바로 시작하기

[uv](https://docs.astral.sh/uv/getting-started/installation/)를 설치한 뒤 검사할 프로젝트 폴더에서 아래 명령을 실행하세요. 처음 실행할 때 PyPI에서 KODA와 의존성을 내려받습니다. 검사는 API 키나 AI 모델 없이 내 컴퓨터에서 실행됩니다.

```sh
uvx --from koda-mcp-security==0.4.0 koda scan .
```

자주 사용한다면 아래 명령으로 CLI와 MCP 서버를 함께 설치하세요.

```sh
uv tool install koda-mcp-security==0.4.0
koda --version
```

Python 3.10 이상 가상 환경에서는 `python -m pip install koda-mcp-security==0.4.0`으로도 설치할 수 있습니다. 로컬 파일 검사는 Linux와 macOS를 지원합니다. Windows에서는 WSL이나 [Linux 컨테이너](#docker로-로컬-실행)를 사용하세요.

GitHub 태그에서 직접 실행하려면 `uvx --from git+https://github.com/jhny-kor/KODA-MCP.git@v0.4.0 koda scan .`을 사용하세요.

## AI 개발 도구에 연결하기

uv를 설치했다면 사용하는 도구에 맞는 명령 하나를 실행하세요. **Codex**는 사용자 설정에 서버를 등록합니다.

```sh
codex mcp add koda -- uvx koda-mcp-security@0.4.0
```

**Claude Code**는 현재 프로젝트에서 나만 사용하는 서버로 등록합니다.

```sh
claude mcp add --scope local --transport stdio koda -- uvx koda-mcp-security@0.4.0
```

설정 파일을 직접 편집할 때는 아래 예제의 `koda` 항목만 추가하세요. Claude Code에서 프로젝트가 공유하는 `.mcp.json`을 쓰면 처음 연결할 때 승인이 필요합니다. KODA를 이미 설치했다면 명령을 `koda-mcp-security`로 바꾸고 인수를 비워도 됩니다.

| 도구 | 설정 예제 |
| --- | --- |
| Codex | [~/.codex/config.toml](examples/codex/config.toml) |
| Claude Code | [.mcp.json](examples/claude-code/mcp.json) |
| Cursor | [.cursor/mcp.json](examples/cursor/mcp.json) |
| VS Code | [.vscode/mcp.json](examples/vscode/mcp.json) |
| Open WebUI | [관리자 화면에서 기존 HTTP 서버 등록](examples/open-webui/README.md) |

로컬 MCP는 포트를 열지 않고 표준 입출력으로 통신합니다. 터미널에서 직접 실행하면 요청을 기다립니다. 기본 도구 5개는 클라이언트가 보낸 텍스트와 메타데이터만 사용합니다.

> 첨부한 app.py를 KODA로 검사하고 수정 전후를 비교해줘. 미평가 범위도 설명하고 HTML 보고서를 만들어줘.

폴더를 직접 읽게 하려면 신뢰하는 클라이언트의 인수 끝에 `"--root", "/내/프로젝트/절대경로"`를 추가하세요. `koda_scan_local`이 활성화됩니다. 상대 경로로 파일·디렉터리·압축 파일을 지정하거나 `{"target":".","git_diff":true}`로 HEAD 이후 변경을 검사합니다. 홈 디렉터리와 파일시스템 루트는 지정할 수 없습니다. HTTP에서는 이 도구를 제공하지 않습니다.

**공유 범위를 확인하세요.** 디렉터리 검사는 Git이 무시하는 파일도 읽을 수 있습니다. 결과에 파일명과 일부 마스킹된 코드가 포함될 수 있고, 연결한 AI 클라이언트가 모델 제공자에게 전달할 수 있습니다. 모델을 거치지 않고 확인하려면 CLI를 사용하세요.

## CLI와 GitHub Actions

```sh
koda preflight service/package.json
koda guidance 'Flask 배포 설정'
koda scan src --standard owasp-top-10-2025
koda scan source.zip --format html --output review.html
koda scan . --git-diff
koda compare --base HEAD --format markdown --output changes.md
koda scan . --standard all --format sarif --output results.sarif
```

- 폴더 검사에서는 지원하지 않는 형식, 심볼릭 링크, 의존성 및 빌드 디렉터리 등을 건너뜁니다. 압축 파일은 경로로 직접 지정합니다. 입력 한도와 제외 내역을 확인하세요.
- Git 모드는 신뢰할 수 있는 일반 저장소 루트에서 실행하세요. 자체 `.git` 디렉터리가 필요합니다. 기준 커밋과 작업 폴더의 원본 바이트를 비교하며 Git이 무시하지 않는 새 파일도 포함합니다. 원격에서 내려받거나 프로젝트 필터를 실행하지 않습니다.
- `scan`과 `compare`는 텍스트, JSON, 단일 HTML, Markdown, SARIF 2.1.0을 출력합니다. JSON은 마스킹된 근거를 담습니다. SARIF에는 현재 발견사항만 들어갑니다. `--max-findings`는 스냅샷당 상세 결과를 1~200건으로 제한하며 기본값은 50입니다.
- 기본 종료 코드 0은 발견사항이 있어도 정상 종료를 뜻하며 변경 없음도 포함합니다. 비교할 변경이 지원하지 않는 형식이나 제외 폴더에만 있으면 미평가로 표시하고 기본값에서는 0을 반환합니다. `--fail-on high`처럼 심각도를 지정하면 현재 발견사항이 기준 이상일 때 1을 반환합니다. 잘못된 입력, 평가·출력 실패, 기준 지정 시 불완전한 검사 등은 2로 표시합니다.
- PR 검사는 [예제 워크플로](examples/github-actions/koda.yml)를 `.github/workflows/koda.yml`에 복사하면 됩니다. 작업 요약에 Markdown을 표시하고 SARIF를 아티팩트로 보관합니다. [배포 및 Action 설정](docs/PUBLISHING.md)을 참고하세요.

## Docker로 로컬 실행

[공개 이미지](https://github.com/jhny-kor/KODA-MCP/pkgs/container/koda-mcp)는 Linux amd64와 arm64를 지원합니다. 아래 명령은 처음 실행할 때 이미지를 내려받고 로컬 MCP 서버를 시작합니다.

```sh
docker run --rm -i --network none --read-only --tmpfs /tmp ghcr.io/jhny-kor/koda-mcp:0.4.0
```

아래 명령은 검사할 프로젝트로 이동한 뒤 실행합니다. 현재 폴더만 읽기 전용으로 연결합니다.

```sh
docker run --rm --network none --read-only --tmpfs /tmp \
  --user "$(id -u):$(id -g)" -v "$PWD:/workspace:ro" \
  --entrypoint koda ghcr.io/jhny-kor/koda-mcp:0.4.0 scan .
```

## 폐쇄망 Open WebUI

기존 서버가 제공하는 여섯 도구와 인증 방식은 유지됩니다. 텍스트 검사에는 클라이언트가 요청에 담은 전체 파일을 사용하며 참고 파일은 문맥으로만 사용합니다. 저장소 압축 파일은 로그인한 사용자가 직접 업로드한 경우에만 Open WebUI에서 가져옵니다. 검사 서버는 개발자 PC 경로나 원격 Git 저장소를 열지 않습니다.

## Open WebUI 요청 처리 흐름

![KODA-MCP 요청 처리 흐름](docs/koda-mcp-flow.png)

실제 파일 검사는 요청마다 새로 만드는 별도 프로세스에서 수행합니다. 상주 템플릿은 인증 설정을 읽기 전에 확보하므로 토큰이 워커로 넘어가지 않습니다. 인증이 실패하면 HTTP 요청을 거부합니다. 검사 입력 한도 초과, 동시 요청, 시간 초과에는 `coverage_status=not_evaluated`를 반환합니다.

확대·검색·단계별 보기가 가능한 대화형 버전은 [`docs/koda-mcp-flow.html`](docs/koda-mcp-flow.html)이며, 원본 명세는 [`docs/koda-mcp-flow.workflow.json`](docs/koda-mcp-flow.workflow.json)입니다.

## 폐쇄망 설치 (0.4.0)

폐쇄망 반입·설치는 [한 번에 설치하기](docs/AIRGAP-QUICKSTART.ko.md)를 먼저 따릅니다. 승인된 매체에는 **`koda-mcp-security-0.4.0-linux-amd64.tar.gz`와 같은 이름의 `.sha256` 두 파일**을 옮깁니다. Linux amd64 Docker 호스트에서 체크섬 검증·압축 해제 후 다음을 실행합니다.

```bash
./install.sh --persist-openwebui
```

설치기는 이미지 적재, 설정 생성·권한 검증, KODA 기동, 내부 health와 MCP 인증·여섯 도구 호출 점검을 수행합니다. 실제 Open WebUI HTTPS Origin과 컨테이너명을 입력합니다. `--persist-openwebui`는 기존 Compose를 확인해 공유 내부 네트워크용 추가 override를 만들고 **Open WebUI 서비스만 재생성**하는 옵션입니다. Compose 원본을 확인할 수 없으면 수동 반영이 필요한 상태로 남습니다. 이후 Open WebUI 재배포에는 생성된 `openwebui-compose.sh` 실행기를 사용합니다. Docker·Open WebUI·LLM은 미리 설치되어 있어야 하며, 관리자 화면의 MCP 등록·권한 부여와 실제 모델 호출 확인은 마지막에 수행합니다.

기본 설치 위치는 `$HOME/koda-mcp/releases/0.4.0-<UTC시각>-<PID>`, 운영 설정은 각 릴리스의 `config/koda_mcp.json`입니다. raw token은 번들에 포함하지 않고 서버 설정에는 SHA-256 digest만 저장합니다. 실제 JSON은 UID `10001:10001`, mode `0400` regular file이며 설치기가 이 조건을 검증합니다. 기존 사용자 계정의 UID를 변경하지 않습니다.

설치·연결 검증이 성공하면 사용하지 않는 구 KODA 이미지·이전 릴리스·임시 복구 파일을 자동 정리합니다. 설치 경로에는 운영 파일만 복사하며 이미지 tar·wheelhouse·소스를 중복 보관하지 않습니다. 다른 컨테이너가 참조하는 자원은 보호하며 결과는 설치 루트의 `cleanup-result.json`에 남깁니다.

전체 빌드·설치·업그레이드·장애 조치는 [폐쇄망 운영 문서](deploy/README-airgap.ko.md), 기능 변경은 [0.4.0 릴리스 안내](docs/RELEASE-0.4.0.ko.md)를 따릅니다.

### 연결망에서 번들 만들기

저장소 루트에서 Linux amd64/Python 3.12용 wheel을 준비합니다. 베이스 이미지·SBOM 도구도 연결망에서 미리 준비해야 합니다.

```bash
pip download --require-hashes -r requirements-linux-amd64-py312.lock \
  --dest wheelhouse --only-binary=:all: \
  --platform manylinux2014_x86_64 --platform any \
  --python-version 3.12 --implementation cp
WHEELHOUSE_DIR="$PWD/wheelhouse" scripts/build_airgap.sh dist
scripts/verify_airgap.sh dist/koda-mcp-security-0.4.0-linux-amd64.tar.gz
```

번들은 사전 빌드한 이미지, 설치·진단 스크립트, Compose·Nginx 예시, 문서, lock·wheel 해시, SBOM, 라이선스 고지와 내부 `SHA256SUMS`를 포함합니다. 폐쇄망에서는 저장소 복제·이미지 빌드·pip 설치·registry 접근이 필요 없습니다. 서버 실행 중 외부 통신 차단은 내부 Docker 네트워크와 운영망 정책으로 유지합니다.

## 개발 환경에서 테스트

연결망 Python 환경에 고정 의존성을 설치한 뒤 실행합니다.

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 -m compileall -q src
```

운영 이미지는 `mcp==2.0.0`, Python 3.12 Linux amd64 wheelhouse로 오프라인 빌드합니다. 설정 파일에는 raw token이 아니라 SHA-256 digest만 넣고, 설정 파일은 실행 UID가 소유한 mode `0400` regular file이어야 합니다.

운영 설정은 설치기로 준비합니다. MCP 엔드포인트는 같은 호스트의 직접 연결이면 `http://koda-mcp:8766/mcp`, 개발자 PC 등 HTTPS 프록시 경유이면 `https://<KODA_FQDN>/mcp`입니다. 프록시가 Host를 `koda-mcp:8766`으로 고정해 전달하므로 두 경로를 동시에 쓸 수 있습니다([운영 문서 3.2·3.3](deploy/README-airgap.ko.md)). 클라이언트별 전용 원본 토큰을 사용하며 TLS 검증을 끄거나 query token을 사용하지 않습니다. `/healthz`는 컨테이너 내부 확인용이고 Nginx에서 외부로 공개하지 않습니다.

응답의 `completed/partial`은 안전·준수 판정이 아니며, finding이 없을 때도 제공된 파일에서 발견사항이 관찰되지 않았다는 의미만 가집니다. 실패·busy·timeout은 작업을 차단하지 않는 `not_evaluated` 상태입니다.

별도 기준을 지정하지 않으면 `sw-dev-security-49`를 선택합니다. 명시적으로 선택할 수 있는 기준은 `cwe-top-25-2025`, `owasp-top-10-2025`, `owasp-asvs-5`, `owasp-proactive-controls`, `sw-dev-security-7-types`, `kisa-secure-coding-guide`입니다. `all`은 KODA core가 탐지한 finding을 기준으로 필터링하지 않고 지원하는 모든 기준 매핑을 붙입니다. 실제 검사 응답의 `selected_standard`가 적용 기준이며, 단일 기준 모드에서는 해당 기준에 매핑되지 않은 규칙이 제외됩니다.

각 guidance item과 finding의 `criteria`에는 감사된 표준 매핑의 기준 ID·항목명·분류·CWE가 포함됩니다. `direct_control`은 탐지 규칙에 직접 연결된 소프트웨어 개발보안 49 항목이고, `related_category`는 CWE·OWASP·KISA의 관련 범주입니다. `all`에서는 각 finding의 모든 지원 기준 매핑을 생략 없이 반환하며, 단일 기준 모드의 `criteria_truncated=true`는 관련 범주 일부가 응답 크기 제한으로 생략됐다는 뜻입니다. `standard_references`에는 판본·발행기관·원문 URL이 있습니다. 이 매핑은 설명 근거이지 형식적 위반·준수 판정이 아닙니다.

각 line-level finding은 `start_line`, `end_line`, `redacted_snippet`, `reason`을 함께 반환합니다. 알려진 비밀번호·토큰·키 값은 snippet에서 `<redacted>`로 완전히 대체됩니다. 여러 줄에서 발견되면 각 줄이 별도 finding으로 반환되며, `findings_truncated=true`이면 안전 한도를 넘어 일부 finding이 생략된 상태입니다.

## HTTP 도구와 단일 검사

| 도구 | 사용 시점 |
| --- | --- |
| `koda_preflight` | 원문을 보내기 전에 제출할 경로·크기·검사 범위·참고 파일 확인 |
| `koda_get_security_guidance` | 작업에 관련된 보안 규칙과 기준 조회 |
| `koda_scan_changed_files` | 제출한 전체 텍스트의 부분 정적 검사 |
| `koda_compare_changed_files` | 수정 전후 전체 파일을 새로 검사하고 결과 비교 |
| `koda_generate_security_report` | 수정 전후를 새로 검사하고 비교 결과와 보고서 본문 받기 |
| `koda_scan_uploaded_archive` | 채팅에 첨부한 저장소 압축 파일(.zip, .tar.gz, .tgz, .tar) 전체 검사 |

### 저장소 전체 검사

저장소 전체는 파일 내용을 하나씩 보내지 않습니다. 사용자가 GitLab 등에서 받은 소스 압축 파일을 Open WebUI 채팅에 첨부하고 "첨부한 저장소를 KODA로 검사해줘"라고 요청하면, 모델이 첨부 파일 id로 `koda_scan_uploaded_archive`를 호출합니다. KODA는 그 사용자의 Open WebUI 인증(`Session` 또는 개인 `sk-` 키)으로 Open WebUI `/api/v1/files/{id}/content`에서 직접 받습니다. 따라서 파일 접근 권한은 Open WebUI가 판단하고, 원문이 모델 토큰을 거치지 않습니다. 서버 공용 Bearer 토큰으로 연결한 경우 `user_credential_required`를 반환합니다. `--openwebui-url` 설정이 필요합니다.

- 호출한 사용자가 직접 올린 파일만 검사합니다. 관리자라도 다른 사용자의 파일은 `archive_not_found`입니다. `file_id`를 생략하면 그 사용자가 가장 최근에 올린 압축 파일을 사용하고, 응답의 `archive.name`·`created_at`으로 어떤 파일인지 확인할 수 있습니다. `path_prefix`로 한 폴더만 검사할 수 있습니다.
- 압축 해제는 메모리 상한(448 MiB 주소 공간)을 둔 별도 프로세스에서 메모리로만 하며 디스크에 원래 경로로 풀지 않습니다. 링크, 상위 경로(`..`), `node_modules`·`vendor`·`dist`·`build`·`.git` 등 의존성·산출물 폴더, 512 KiB 초과 파일, 바이너리, 지원하지 않는 형식은 건너뛰고 `files_skipped`에 사유별 개수로 남깁니다.
- 기본 한도는 압축 파일 64 MiB(`KODA_MCP_MAX_ARCHIVE_MB`, 1–128), 항목 10만 개(zip 중앙 디렉터리 32 MiB), 검사 파일 2만 개, 압축 해제 합계 1 GiB, 시간 120초(최대 140초)입니다. 한도에 걸리면 `execution_status=partial`과 `coverage_gaps`로 알립니다.
- 응답은 전체 발견 수(`findings_total`), 심각도·규칙별 개수, 발견이 많은 파일, 상위 `max_findings`건(기본 50, 최대 200)입니다. 서버 전체에서 압축 검사는 한 번에 하나만 실행하고(그 외는 `busy`), 묶음마다 일반 검사 슬롯을 잡았다 놓으므로 다른 사용자의 단일 검사가 사이사이 실행됩니다.
- Open WebUI 관리자 설정의 업로드 최대 크기(`rag.file.max_size`)와 허용 확장자에 zip·tar.gz가 막혀 있으면 첨부 자체가 거부됩니다.

`koda_preflight`에는 `files`, 선택적인 `context_files`를 각각 `{path, size_bytes?}` 목록으로 보냅니다. 예를 들어 `{"files":[{"path":"service/package.json"}]}`을 보내면, 같은 디렉터리의 잠금 파일이 제출 목록에 없을 때 참고 파일 후보를 안내합니다. `ready`는 제출한 메타데이터가 경로·파일 수·신고한 크기 한도에 맞는다는 뜻입니다. 원문을 받지 않으므로 워커를 실행하지 않고 실제 크기·줄 길이·내용을 확인하지 않습니다. 결과의 검사 상태는 `coverage_status=not_evaluated`입니다. 잠금 파일 안내는 제출 목록에 한하며 저장소의 실제 유무를 확인하지 않습니다.

실제 단일 검사는 `files`와 선택적인 `context_files`에 `{path, content}`로 전체 텍스트를 보내야 합니다. 기본 `detail=full`은 발견사항과 근거를 반환합니다. `detail=summary`는 `details_omitted=true`로 표시하고 발견사항과 스니펫을 생략합니다. 반환 건수, 심각도·확인 상태별 건수, 검사 상태, 범위 제한, 잘림 여부, 엔진 정보를 남깁니다. `next_action`의 `code`와 `message`로 예를 들어 `busy`일 때 재시도, 입력이 너무 클 때 범위 조정, 근거가 필요할 때 같은 입력·기준으로 `detail=full` 재요청을 안내합니다. 잘린 결과에서 표시한 건수는 전체 발견 수의 하한입니다.

상세 finding의 `evidence_status=observed`와 `evidence_trace`는 제출한 파일에서 관찰한 위치나 설정을 나타냅니다. 예를 들어 `app.run(debug=True)`가 발견된 줄은 `matched_setting`으로 표시합니다. 잠금 파일이 제출되지 않은 경우 근거는 제출 목록에 한합니다. 근거를 만들 수 없으면 `unavailable`로 반환합니다. 이 관찰은 함수 간 흐름, 런타임 동작 또는 실제 악용 가능성의 확인을 의미하지 않습니다.

## 수정 전후 비교·점검 보고서 API

`koda_compare_changed_files`는 클라이언트가 전달한 수정 전·후 전체 파일 내용을 각각 새로 검사하고 발견사항을 비교합니다. `koda_generate_security_report`는 같은 입력을 **독립적으로 다시 검사**한 뒤 Markdown 또는 HTML 보고서 본문을 응답 문자열로 반환합니다. 보고서 파일은 서버 디스크에 저장하지 않습니다.

두 도구 모두 `before_files`, `after_files`, 선택적인 `standard`를 받습니다. 각 버전은 검사 대상 1개 이상이며 검사 대상과 참고 파일을 합쳐 최대 20개, 파일당 UTF-8 512 KiB 이하입니다. 두 버전의 검사 대상·참고 파일 내용 합계는 5 MiB 이하입니다. 상대 경로와 전체 텍스트를 보내며 Git diff나 삭제 표시를 보내지 않습니다. 서버는 저장소·GitLab에 접근하지 않고 이전 결과·원본 소스를 보관하지 않습니다. 요청별 검사에만 임시 파일을 사용하며 각 검사 후 삭제합니다. 로그에는 양쪽 파일 수·바이트 수, 실행 상태·심각도별 수·정리 상태만 남기고 원본 코드를 기록하지 않습니다.

MCP `tools/call`의 `params` 예시:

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
| `persistent` | 같은 파일·규칙·마스킹 코드가 같은 위치에서 다시 탐지 |
| `moved` | 유일하게 대응하는 같은 코드가 다른 줄에서 다시 탐지 |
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

보고서 응답의 `comparison`에는 구조화된 비교 결과, `media_type`에는 `text/markdown` 또는 `text/html`이 들어갑니다. `report_status=ready`일 때 Markdown은 기존처럼 `report` 하나에 담깁니다. HTML은 `report`를 `report.html`로, `report_detail`을 `report-detail.html`로 각각 UTF-8로 저장합니다. 두 파일을 Linux의 같은 폴더에 두고 `report.html`을 열면 요약과 상세를 양방향 링크로 이동할 수 있습니다. 상세에는 기준·마스킹 코드·탐지 근거·권고·재검사 상태를 표시합니다. 두 값은 파일 경로나 다운로드 URL이 아닌 HTML 본문입니다. `report_status=omitted`는 요약 모드에서 본문을 만들지 않은 상태이고, `too_large`는 응답 한도로 본문을 제공하지 못한 상태입니다. `too_large`일 때는 비교 상태와 범위를 확인하고 더 작은 범위로 다시 요청합니다.

비교·보고서는 양쪽 입력을 먼저 검증하고 하나의 실행 슬롯에서 두 검사를 **순차 실행**합니다. 짧은 대기는 기본 2초, 최대 10초이며 대기 요청은 최대 4건입니다. 자리가 나지 않으면 `busy`로 반환합니다. `total_timeout_seconds`는 검증·대기를 포함한 전체 검사 예산으로 기본·최대 120초이며 개별 검사는 최대 60초입니다. 예산 소진 또는 첫 검사 실패 시 다음 검사를 생략하고 `comparison_timeout` 또는 `comparison_aborted`를 표시합니다. 프로세스 종료·임시 파일 정리는 예산 이후에도 완료하며 보고서 렌더링 시간은 검사 예산과 별도입니다. 단일 검사도 같은 대기열에서 최대 2초 기다린 뒤 자리가 없으면 `busy`입니다. 동시에 실행하는 검사 수는 `KODA_MCP_MAX_CONCURRENT_SCANS`(1~4)이며 설치기는 Docker CPU가 2개 이상이면 CPU 2개·2건, 아니면 1개·1건으로 설정합니다. 클라이언트·HTTPS 프록시의 응답 대기 시간을 함께 확인해야 합니다. 배포 Nginx 예시의 `proxy_read_timeout`은 두 번의 검사와 정리 시간을 고려해 150초로 설정했습니다. 기존 운영 설정은 자동으로 변경되지 않으므로 적용 여부와 클라이언트 시간 제한을 확인합니다.

## 응답 크기·참고 파일·파일명 변경·계측

기본 `detail=full`은 기존처럼 모든 구조화 비교 결과를 반환합니다. 비교 도구는 `full`, `summary`를 지원하고 보고서 도구는 다음 세 모드를 지원합니다.

| `detail` | `comparison` | 보고서 본문 |
| --- | --- | --- |
| `full` (기본) | 전후 검사·발견사항·변경 목록 전체 | Markdown 하나 또는 HTML 요약·상세 두 개 |
| `summary` | 상태·건수·기준·엔진·한계·파일 해시·성능 | `null` (렌더링 생략) |
| `report` | 요약 | Markdown 하나 또는 HTML 요약·상세 두 개 |

요약은 `details_omitted=true`이며 발견사항·코드를 포함하지 않습니다. 미검사·오류·결과 잘림은 그대로 보존합니다. 요약을 탐지 0건으로 해석하지 않습니다. 보고서 도구 한 번으로 비교와 보고서를 함께 받을 수 있으며, 결과 ID 저장소나 원본 소스 캐시는 만들지 않습니다.

단일 검사에는 `context_files`, 비교·보고서에는 `before_context_files`, `after_context_files`로 참고 파일의 전체 내용을 전달합니다. 예를 들어 변경된 `package.json`의 기존 잠금 파일을 참고용으로 제공할 수 있습니다. 검사 대상과 참고 파일의 경로는 중복할 수 없으며 같은 경로를 포함한 입력은 거부합니다. 참고 파일이 제공됐다는 것은 전체 저장소·설정의 정확성을 검증했다는 뜻이 아닙니다. 참고 파일 자체를 점검하려면 검사 대상에 넣어야 합니다.

파일명 변경은 `path_mappings`에 명시합니다. 한쪽에서 파일이 빠졌다는 이유만으로 삭제·수정 완료로 추정하지 않으며, 일대일 대응과 실제 제공 경로를 검증합니다. 반복된 동일 코드도 마스킹되지 않은 주변 문맥으로 유일하게 연결할 수 있을 때만 대응하며, 불확실한 항목은 `needs_review`를 유지합니다.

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

`performance.phase_ms`에는 검증·임시 파일 쓰기·워커·결과 읽기·정리·전체 시간이 밀리초로 들어갑니다. `performance.files[].check_ms`는 검사 파일별 비밀값·의존성·설정·코드 검사 시간이며 `peak_rss_bytes`는 해당 워커 프로세스 최대 RSS입니다. 워커가 실행되지 않았거나 계측을 반환하지 못한 경우 파일별 시간·RSS는 없을 수 있습니다. 비교의 `performance_ms`에는 대기·전후 검사·비교 시간을 기록합니다. 서버 로그는 파일 경로·코드 없이 합산 시간·RSS와 비교 상태를 기록하며, 개별 환경에서 측정한 값은 다른 환경의 처리량을 보장하지 않습니다.

보고서에는 신규 high/critical 우선 요약, 심각도×변경 상태 표, 상세 목차·이동 링크, 인쇄 스타일이 포함됩니다. 상태별 건수는 비교 레코드 수로, 대응이 모호한 경우 수정 전후 항목이 각각 별도 레코드가 될 수 있습니다. 미탐지를 해결 검증으로 표현하지 않습니다.

## Open WebUI 연결

[폐쇄망 설치 문서의 Open WebUI 연결 절차](deploy/README-airgap.ko.md#4-open-webui-연결)를 따릅니다. 공유 Docker 네트워크 또는 HTTPS 프록시 선택, 원본 Bearer 토큰 등록, 실제 도구 호출 확인과 오류별 조치가 포함되어 있습니다.

단일 검사·비교·보고서는 외부 자원을 읽지 않는 MCP Apps 결과 카드 `ui://koda/results.html`을 제공합니다. 카드와 파일 저장 기능은 호스트가 지원할 때 표시됩니다. 설치 대상 Open WebUI와 브라우저에서 카드 표시·저장 및 실제 모델 호출은 별도로 확인해야 합니다. 카드가 표시되지 않으면 구조화 결과와 텍스트 응답을 사용하고, HTML은 응답 본문을 위 두 파일로 직접 저장할 수 있습니다.
