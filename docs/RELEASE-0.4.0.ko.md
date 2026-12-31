# KODA MCP 0.4.0 릴리스 안내

[로컬 설치 및 사용](../README.ko.md) · [폐쇄망 설치](AIRGAP-QUICKSTART.ko.md) · [GitHub Marketplace](https://github.com/marketplace/actions/koda-security-review) · [배포 절차](PUBLISHING.md)

## 배포 경로별 버전

[PyPI의 `0.4.0.post1`](https://pypi.org/project/koda-mcp-security/0.4.0.post1/)은 패키지 소개와 문서 링크를 바로잡은 배포본입니다. 실행 코드와 검사 규칙은 `0.4.0`과 같습니다. 이미 `0.4.0`을 쓰고 있다면 이 변경 때문에 다시 설치할 필요가 없습니다.

| 확인할 항목 | 버전 또는 이름 |
| --- | --- |
| PyPI에서 `0.4.0.post1` 설치 후 `python -m pip show koda-mcp-security` | `0.4.0.post1` |
| `koda --version`, `koda-mcp-security --version`, 검사 결과의 `engine.mcp_server_version` | `0.4.0` |
| [GitHub 릴리스](https://github.com/jhny-kor/KODA-MCP/releases/tag/v0.4.0)와 [GitHub Action](https://github.com/marketplace/actions/koda-security-review) | `v0.4.0` · `jhny-kor/KODA-MCP@v0.4.0` |
| 공개용 GHCR 이미지 | `ghcr.io/jhny-kor/koda-mcp:0.4.0` |
| 폐쇄망 Linux amd64 번들 | `koda-mcp-security-0.4.0-linux-amd64.tar.gz`와 `koda-mcp-security-0.4.0-linux-amd64.tar.gz.sha256` |

[PyPI 배포 작업](https://github.com/jhny-kor/KODA-MCP/actions/runs/52634108805)은 [`v0.4.0.post1` 태그](https://github.com/jhny-kor/KODA-MCP/tree/v0.4.0.post1)의 커밋에서 실행했습니다. PyPI에서 받은 wheel과 소스 배포본은 이 작업의 산출물과 각각 일치합니다. 기존 `0.4.0`과 비교해 실행 파일 28개, 두 명령의 진입점, 의존성이 같습니다. 배포 설명과 버전 정보가 다르므로 PyPI 파일은 PyPI의 해시로, GitHub 첨부 파일은 릴리스의 `SHA256SUMS`로 확인하세요.

## 사용자별 변경 사항

- **기존 Open WebUI**는 인증된 Streamable HTTP와 기존 네트워크를 유지합니다. 추가된 `koda_scan_uploaded_archive`는 로그인한 사용자의 첨부 파일만 가져옵니다. 서버 공용 토큰은 첨부 파일을 읽을 수 없습니다. Open WebUI 주소 및 사용자 인증, 업로드 크기와 허용 형식, 모델의 도구 호출을 설치한 버전에서 확인하세요.
- **개발자 PC**에서는 `koda-mcp-security`로 로컬 MCP를 실행합니다. 기본 다섯 도구는 전달한 텍스트·메타데이터를 사용합니다. 신뢰하는 프로젝트의 경로를 `--root`로 지정한 경우에만 `koda_scan_local`을 쓸 수 있습니다.
- **터미널**에서는 `koda scan`으로 파일·폴더·압축 파일을 검사하고 `koda compare --base HEAD`로 Git 변경 전후를 비교합니다. JSON 외 요약 형식은 코드 조각을 싣지 않습니다. CLI의 HTML 보고서는 한 파일이고, MCP의 HTML 보고서는 서로 연결된 두 파일입니다.
- **GitHub Actions**는 변경 내역과 검사 제한을 작업 요약에 기록하고 선택한 형식의 경로를 출력합니다. 기본 설정에서는 발견사항으로 빌드를 차단하지 않습니다. 실패·누락·잘림 여부를 확인하세요.

## 폐쇄망 적용

이미 사용 중인 환경은 [업그레이드 안내](../deploy/README-airgap.ko.md)를 따릅니다. 기존 설정과 토큰을 유지할 때 `patch.sh`의 적용 조건을 확인하세요. 신규 설치는 [빠른 설치](AIRGAP-QUICKSTART.ko.md)를 따릅니다. 공개 번들 안의 문서는 최초 릴리스 시점의 사본입니다. 반입 전에 GitHub의 최신 빠른 설치와 운영 문서를 함께 저장하세요. 공개용 표준 입출력 이미지와 폐쇄망 HTTP 이미지는 실행 방식이 다릅니다. 폐쇄망에 GitHub, PyPI 또는 외부 레지스트리 접근을 추가할 필요가 없습니다.

검사 엔진의 규칙과 기준 매핑은 이번 배포에서 그대로 유지했습니다. 미탐지는 해결이나 안전성을 증명하지 않습니다.
