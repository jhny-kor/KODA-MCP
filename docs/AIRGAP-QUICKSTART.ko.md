# KODA MCP 0.4.0 폐쇄망 빠른 설치

대상은 **Linux amd64, Docker Engine·Docker Compose v2 설치 완료, 같은 Docker 호스트에서 실행 중인 Open WebUI**입니다. 일반 사용자 계정으로 시작하며 Docker 접근·파일 소유권 변경에 필요한 경우 sudo를 사용합니다. Open WebUI·LLM·Docker 설치 파일은 이 번들에 포함하지 않습니다.

## 1. 두 파일 반입 후 검증

승인된 매체에서 아래 두 파일을 같은 디렉터리로 복사합니다. 별도로 전달받은 승인 해시와도 대조합니다. 같은 매체에 있는 체크섬 파일만으로 배포 출처가 인증되지는 않습니다.

- `koda-mcp-security-0.4.0-linux-amd64.tar.gz`
- `koda-mcp-security-0.4.0-linux-amd64.tar.gz.sha256`

Linux 서버의 Bash에서 실행합니다.

```bash
sha256sum -c koda-mcp-security-0.4.0-linux-amd64.tar.gz.sha256 && \
  tar -xzf koda-mcp-security-0.4.0-linux-amd64.tar.gz && \
  cd koda-mcp-security-0.4.0-linux-amd64 && \
  ./install.sh --persist-openwebui
```

체크섬이 틀리면 설치하지 않습니다. 기존 릴리스 디렉터리에 덮어 풀지 말고 비어 있는 반입 디렉터리를 사용합니다.

**이미 KODA를 쓰고 있고 PC에서도 호출하려면** `install.sh` 대신 `patch.sh` 하나로 끝냅니다. 기존 컨테이너·설정·토큰·Open WebUI URL(`http://koda-mcp:8766/mcp`)은 그대로 이어받고, HTTPS 프록시와 PC 토큰을 추가한 뒤 두 경로를 검증합니다. 자세한 내용은 [0.4.0 릴리스 안내](RELEASE-0.4.0.ko.md)를 봅니다.

```bash
./patch.sh --fqdn koda-mcp.corp.example \
  --tls-cert /secure/koda-mcp.crt --tls-key /secure/koda-mcp.key
```

PC 사용자가 별도 토큰 대신 자기 Open WebUI API 키(`sk-…`)를 쓰게 하려면 `--openwebui-url http://open-webui:8080`을 더합니다. 모두 옮겨 간 뒤에는 `--remove-pc-token`으로 공용 PC 토큰을 지우고, Open WebUI 연결의 Auth를 `Session`으로 바꾸면 채팅 도구 호출도 사용자별로 기록됩니다.

## 2. 설치 질문에 입력

- **Open WebUI Origin:** 브라우저에서 사용하는 실제 HTTPS 주소. 예: `https://chat.internal.example` (경로와 끝 `/` 제외).
- **KODA public host:** 신규 설치의 기본값은 `koda-mcp:8766`입니다. 다른 Host가 필요하면 실행할 때 `--public-host HOST[:PORT]`로 지정합니다.
- **Open WebUI 컨테이너:** 실행 중인 컨테이너가 하나면 자동으로 찾습니다. 여러 개이거나 자동 탐색이 실패하면 `--openwebui-container 실제이름`으로 다시 실행합니다.
- **토큰:** 신규 설치는 전용 토큰을 자동 생성합니다. 기존 설정을 인계하면서 원본 토큰 파일이 없으면 숨김 입력을 요청합니다. 토큰은 `$HOME/koda-mcp/client-token.txt`(mode `0600`)에 저장되고 화면에는 출력되지 않습니다. 서버 JSON에는 digest만 저장합니다.

`--persist-openwebui`는 공유 내부 네트워크를 기존 Open WebUI Compose에 추가하는 override를 생성하고 Open WebUI만 재생성합니다. 실행 중 채팅은 잠시 끊길 수 있습니다. 기존 볼륨·모델 네트워크·환경변수를 유지하며 자동으로 Compose 원본을 확인할 수 없으면 수동 적용 안내를 출력합니다. 이후 재배포에는 `$HOME/koda-mcp/openwebui-compose.sh` 실행기를 사용합니다. 원본 Compose만 사용해 다시 생성하면 추가 네트워크가 빠질 수 있습니다. **수동 적용 대기 상태는 영구 연결 완료가 아닙니다.**

설치와 연결 검사가 성공하면 사용하지 않는 구 KODA 이미지·이전 릴리스·임시 복구 파일을 자동 삭제합니다. 현재 실행 파일만 설치하며 이미지 tar·wheelhouse·소스를 설치 경로에 중복 복사하지 않습니다. 다른 컨테이너가 참조하는 이미지는 유지하고, 정리 결과는 `$HOME/koda-mcp/cleanup-result.json`에 기록합니다. 검증 실패 시 정리하지 않습니다.

비대화형 실행이 필요하면 실제 값을 넣습니다. 토큰 자체를 명령 인자로 쓰지 않습니다.

```bash
./install.sh --persist-openwebui \
  --origin https://chat.internal.example \
  --public-host koda-mcp:8766 \
  --openwebui-container open-webui \
  --token-file /secure/koda-token \
  --non-interactive
```

`/secure/koda-token`은 설치 전에 실제 원본 토큰을 담은 접근 제한 파일로 준비합니다. 별도 Open WebUI 연결을 하려면 `--skip-openwebui`를 사용합니다. `--install-dir`와 `--project`로 기존 운영 경로·Compose 프로젝트를 지정할 수 있습니다. 다른 프로젝트명으로 설치하면 기존 서버와 별개로 기동될 수 있으므로 업그레이드에서는 실제 기존 프로젝트를 사용합니다.

## 3. Open WebUI 관리자 화면에서 등록

설치기 종료 안내에 나온 URL과 원본 토큰으로 연결을 등록합니다. 설치기는 Open WebUI 설정 DB를 수정하거나 등록을 자동 생성하지 않습니다. 메뉴 번역·배치는 설치된 Open WebUI 버전마다 다를 수 있습니다. 관리자 **Connections / Integrations → External Tool Servers → Add Connection**에서 설정합니다.

| 항목 | 값 |
| --- | --- |
| Type | MCP (Streamable HTTP) |
| Server URL | 설치기 종료 안내의 URL. 신규 내부 연결 기본값은 `http://koda-mcp:8766/mcp` |
| Authentication | Bearer |
| Key / Token | **원본 토큰만** (접두어·digest·토큰 ID 제외) |
| Function Name Filter List | 우선 비움. 빈 필터에서 오류일 때만 `,` 하나로 재시도 |
| Access | 실제 사용할 사용자·그룹에 권한 부여 |

연결 확인 후 다음 여섯 도구가 모두 보여야 합니다.

1. `koda_preflight`
2. `koda_get_security_guidance`
3. `koda_scan_changed_files`
4. `koda_compare_changed_files`
5. `koda_generate_security_report`
6. `koda_scan_uploaded_archive` (채팅에 첨부한 저장소 압축 파일 전체 검사, `Session` 인증 필요)

저장 후 새 채팅에서 KODA 도구를 켜고 작은 파일의 경로와 전체 내용을 전달해 실제 검사를 요청합니다. 관리자 목록 조회·설치기의 직접 도구 호출 성공만으로 모델의 도구 선택·인자 생성까지 검증한 것은 아닙니다.

```text
KODA의 koda_scan_changed_files를 실제로 호출해 아래 전체 파일을 점검해줘.
경로: app.py
내용:
from flask import Flask
app = Flask(__name__)
app.run(debug=True)
```

채팅의 실제 도구 호출 상세에서 `execution_status`, `received_file_count`, `coverage_gaps`, `unevaluated_files`, `findings_truncated`를 확인합니다. 위 코드는 점검용 문자열이며 실행하지 않습니다. 수정 전후 비교·HTML/Markdown 보고서 요청 예제는 [README](../README.ko.md#수정-전후-비교점검-보고서-api)에 있습니다.

설치 대상의 Open WebUI와 브라우저에서 결과 카드 표시 및 보고서 저장은 따로 확인합니다. 카드가 표시되지 않으면 기존 도구 결과와 텍스트를 사용합니다. HTML 본문 `report`와 `report_detail`을 각각 `report.html`과 `report-detail.html`로 같은 폴더에 저장하면 두 페이지를 오갈 수 있습니다.

## 4. 실패하면

번들 루트의 `./doctor.sh`로 상태를 다시 진단하고 설치기가 출력한 경로·상태를 확인합니다. 토큰·설정 JSON 전체·검사 소스는 외부에 공유하지 않습니다. HTTP `401`은 인증 없는 요청의 정상 거부, `421`은 Host, `403`은 Origin, `404`는 경로 문제입니다. 전체 진단과 업그레이드·복구 절차는 [운영 문서](../deploy/README-airgap.ko.md)를 따릅니다.

Open WebUI 설정의 최신 동작은 [공식 MCP 문서](https://docs.openwebui.com/features/extensibility/mcp/)를 2026-10-21에 확인했습니다. 이 문서의 주소·컨테이너명은 예시이며 실제 운영 환경으로 바꿉니다.
