# KODA MCP 0.4.0 폐쇄망 빠른 설치

Linux amd64 서버에서 Open WebUI와 KODA를 같은 Docker 네트워크로 연결하는 절차입니다. 서버에 Docker Engine, Docker Compose v2, Bash, tar, sha256sum이 필요합니다. Open WebUI 컨테이너와 도구 호출을 지원하는 모델은 미리 준비하세요. 설치기는 일반 사용자로 실행하고 Docker 접근에 필요하면 sudo를 사용합니다.

기본 설치로 텍스트 검사와 비교·보고서 도구를 쓸 수 있습니다. **채팅에 올린 ZIP까지 검사하려면** 설치 후 [사용자 인증 설정](../deploy/README-airgap.ko.md#34-open-webui-사용자-인증)을 추가하세요. 같은 호스트에서 사용하는 경우 별도 HTTPS 프록시를 만들 필요가 없습니다.

## 1. 반입 파일 선택과 검증

연결망 PC에서 [GitHub 릴리스 v0.4.0](https://github.com/jhny-kor/KODA-MCP/releases/tag/v0.4.0)의 아래 두 파일을 받습니다. `koda-mcp-stdio-*`는 로컬 클라이언트용 이미지입니다. 폐쇄망의 Open WebUI에는 아래 HTTP 서버 번들을 사용하세요.

- `koda-mcp-security-0.4.0-linux-amd64.tar.gz`
- `koda-mcp-security-0.4.0-linux-amd64.tar.gz.sha256`

공개 번들에는 최초 배포 당시의 문서가 들어 있습니다. 반입 전 이 문서와 [운영 안내서](../deploy/README-airgap.ko.md)의 최신 사본도 함께 저장하세요.

승인된 매체에서 두 파일을 새 디렉터리에 복사합니다. Linux 서버에서 다음을 실행하고 별도 경로로 받은 승인 해시와 대조하세요. 공개된 v0.4.0 번들의 SHA-256은 `84af4e338ba3e242b390d38398666bfae4d8b86e7a4999eaf5ac1a57c90ef78c`입니다. 직접 빌드했다면 해당 빌드의 승인 해시를 사용합니다.

```bash
sha256sum koda-mcp-security-0.4.0-linux-amd64.tar.gz
```

해시가 일치할 때만 체크섬 파일을 확인하고 압축을 풉니다. 같은 매체에 있는 체크섬만으로는 배포 출처를 확인할 수 없습니다.

```bash
sha256sum -c koda-mcp-security-0.4.0-linux-amd64.tar.gz.sha256 && \
  tar -xzf koda-mcp-security-0.4.0-linux-amd64.tar.gz && \
  cd koda-mcp-security-0.4.0-linux-amd64
```

## 2. 설치 방식 선택

압축을 푼 번들 루트에서 **한 가지 방법만** 실행하세요. 업그레이드라면 기존 설치 경로와 Compose 프로젝트명을 먼저 확인합니다. 기본값은 `$HOME/koda-mcp`와 `koda-mcp`입니다. 다르면 `--install-dir`와 `--project`를 지정하세요. 성공하면 이전 릴리스와 사용하지 않는 구 이미지가 자동 정리됩니다. 복구에 필요한 원본 번들과 설정·토큰은 [운영 절차](../deploy/README-airgap.ko.md#6-업그레이드와-자동-정리)에 따라 별도로 보호하세요.

### Open WebUI만 연결

```bash
./install.sh --persist-openwebui
```

- 신규 설치 시 브라우저에서 사용하는 Open WebUI의 HTTPS Origin을 입력합니다. 예를 들어 `https://chat.internal.example`처럼 경로와 끝 `/`를 제외합니다.
- KODA가 허용하는 HTTP Host의 기본값은 `koda-mcp:8766`입니다. 별도 주소가 필요한 신규 설치는 `--public-host HOST[:PORT]`를 사용합니다.
- Open WebUI 컨테이너를 자동으로 식별하지 못하면 `--openwebui-container 실제이름`을 추가합니다.
- 신규 설치는 전용 토큰을 자동 생성합니다. 기존 설정을 이어받을 때 원본 토큰 파일이 없으면 숨김 입력으로 요청합니다. 원본은 `$HOME/koda-mcp/client-token.txt`에 권한 `0600`으로 저장하고 화면에 출력하지 않습니다. 서버 JSON에는 토큰의 SHA-256만 저장합니다.

`--persist-openwebui`는 기존 Compose에 공유 내부 네트워크를 추가하는 override를 생성하고 Open WebUI 서비스만 다시 올립니다. 채팅이 잠시 끊길 수 있습니다. 기존 네트워크·볼륨은 유지합니다. 이후 재배포에는 생성된 `$HOME/koda-mcp/openwebui-compose.sh`를 사용하세요. 실행 중인 컨테이너에만 연결된 `live_attachment_persistence_pending` 상태에서는 재생성 시 연결이 사라질 수 있습니다. Compose 원본을 찾지 못했거나 설치가 중단됐다면 [네트워크 설정](../deploy/README-airgap.ko.md#3-docker-네트워크와-영구-연결)을 확인하세요.

무인 신규 설치라면 다음처럼 실제 주소와 토큰 파일을 지정합니다. `--token-file`에는 공백 없는 인쇄 가능 ASCII 문자 32개 이상의 원본 토큰을 넣은 일반 파일이 필요합니다. 파일 크기는 줄바꿈 포함 최대 4,096바이트, 권한은 `0600`입니다.

```bash
./install.sh --persist-openwebui \
  --origin https://chat.internal.example \
  --public-host koda-mcp:8766 \
  --openwebui-container open-webui \
  --token-file /secure/koda-token \
  --non-interactive
```

KODA만 설치하고 네트워크를 따로 구성하려면 `--persist-openwebui` 대신 `--skip-openwebui`를 사용합니다.

### 개발자 PC용 HTTPS 프록시도 연결

같은 반입본의 `patch.sh`가 먼저 `install.sh`를 실행한 뒤 프록시와 PC 토큰을 설정합니다. 아래는 내부 CA로 발급받은 인증서와 Open WebUI 사용자 인증을 함께 사용하는 예입니다. PC에서 접근할 포트와 방화벽 정책을 먼저 확인하세요.

```bash
./patch.sh --persist-openwebui \
  --fqdn koda-mcp.corp.example \
  --tls-cert /secure/koda-mcp.crt --tls-key /secure/koda-mcp.key \
  --ca-file /secure/corp-ca.pem \
  --openwebui-container open-webui --openwebui-url http://open-webui:8080
```

`--openwebui-url`은 **`patch.sh` 옵션**입니다. KODA 컨테이너에서 접근할 수 있는 신뢰된 Open WebUI 주소를 지정합니다. 사용자 인증이 필요 없으면 이 옵션을 생략합니다. 공용 PC 토큰을 폐기하려면 먼저 개인 API 키로 연결되는지 확인하고 [PC 인증 절차](../deploy/README-airgap.ko.md#34-open-webui-사용자-인증)를 따르세요.

## 3. Open WebUI 관리자 화면에서 등록

설치기는 Open WebUI 설정 DB를 변경하지 않습니다. 관리자 **Settings → Integrations → Tools → Connectors → + → MCP**에서 연결을 추가합니다. 이전 버전에서는 **External Tool Servers**로 표시될 수 있습니다. [공식 MCP 연결 안내](https://docs.openwebui.com/features/tools/mcp/)

| 항목 | 값 |
| --- | --- |
| Type | MCP (Streamable HTTP) |
| Connection ID | 예를 들어 `koda` |
| Server URL | 설치기 안내의 내부 URL. 기본값은 `http://koda-mcp:8766/mcp` |
| Auth | 기본 설치는 `Bearer`. 사용자 인증을 설정했다면 `Session` |
| Key / Token | `Bearer`에는 KODA 전용 원본 토큰만 입력합니다. 접두어·해시·토큰 ID를 제외합니다. `Session`은 비워 둡니다. |
| Function Name Filter List | 전체 도구를 보려면 비워 둡니다. |
| Access | 실제 사용할 사용자·그룹에만 권한을 부여합니다. |

**공유 연결의 Bearer 칸에 개인 Open WebUI API 키를 넣지 마세요.** 연결을 사용하는 모든 요청이 같은 키로 전송됩니다. 개인별 인증에는 `Session`을 사용합니다.

**Verify Connection → Save**를 누르고 새 채팅의 **+ → Tools**에서 KODA를 켭니다. 아래 여섯 도구가 등록되며 모델에게 보이는 이름에는 연결 ID가 붙을 수 있습니다.

1. `koda_preflight`
2. `koda_get_security_guidance`
3. `koda_scan_changed_files`
4. `koda_compare_changed_files`
5. `koda_generate_security_report`
6. `koda_scan_uploaded_archive`

## 4. 실제 호출 확인

새 채팅에서 아래 문자열로 검사를 요청합니다. 예제 코드는 실행하지 않습니다.

```text
KODA의 koda_scan_changed_files를 실제로 호출해 아래 전체 파일을 점검해줘.
경로: app.py
내용:
from flask import Flask
app = Flask(__name__)
app.run(debug=True)
```

호출 상세에서 `execution_status=completed`, `received_file_count=1`과 `config.debug-enabled`를 확인합니다. `coverage_gaps`, `unevaluated_files`, `findings_truncated`도 함께 봅니다. 결과 카드 표시·브라우저 저장은 설치 대상에서 따로 확인하세요. HTML 보고서가 준비되면 `report`와 `report_detail`을 각각 `report.html`과 `report-detail.html`로 같은 폴더에 저장합니다. [비교·보고서 예제](../README.ko.md#수정-전후-비교점검-보고서-api)

첨부 검사는 `Session`으로 연결한 다음 본인 계정으로 위의 `app.py` 한 개가 든 작은 ZIP을 올립니다. “방금 첨부한 ZIP의 파일 ID로 KODA의 koda_scan_uploaded_archive를 호출해 줘”라고 요청하고 응답의 `archive.file_id`, `archive.name`, `files_scanned=1`을 확인하세요. KODA 공용 토큰으로도 도구 이름은 보이지만 호출하면 `user_credential_required`로 거부됩니다. [첨부 검사와 한도](../deploy/README-airgap.ko.md#44-채팅에-첨부한-압축-파일-검사)

## 5. 실패하면

설치가 한 번 이상 성공했다면 번들 루트에서 `./doctor.sh`를 실행합니다. 기본 경로를 바꿨다면 `--install-dir`도 지정하세요. 최초 설치가 실패했다면 설치기가 출력한 단계와 오류를 먼저 확인합니다. 토큰·설정 JSON 전체·검사 소스는 외부에 공유하지 마세요.

인증 없는 요청의 `401`은 정상입니다. 인증한 요청도 `401`이면 토큰과 허용 역할을 확인하세요. `421`은 Host, `403`은 Origin, `404`는 경로, `503`은 사용자 인증 서버 연결을 먼저 확인합니다. [운영 및 진단 문서](../deploy/README-airgap.ko.md)
