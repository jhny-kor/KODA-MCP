# KODA MCP 0.4.0 폐쇄망 설치·연결·운영

2026-10-21 개정. 이전 반입·설치 중 확인된 설정 경로·권한, 이미지 태그, Docker 네트워크, Host·Origin·토큰과 Open WebUI 도구 표시 문제를 현재 설치 절차에 반영했습니다. 처음 설치할 때는 [빠른 설치](../docs/AIRGAP-QUICKSTART.ko.md)를 따릅니다. 구 압축본의 태그·해시·테스트 수는 이 릴리스에 사용하지 않습니다.

## 1. 대상과 반입물

운영 대상은 **Linux amd64 / Python 3.12 이미지**입니다. Docker Engine, Docker Compose v2, Bash·tar·SHA-256 도구가 미리 설치되어 있어야 합니다. 호스트에 Python·pip를 설치할 필요는 없습니다. 일반 사용자로 실행하며 필요한 Docker·파일 소유권 작업에만 sudo를 사용합니다. 사용자 계정 자체의 UID는 바꾸지 않습니다. Open WebUI·LLM·Docker와 TLS 인증서는 번들에 포함하지 않습니다.

| 파일 | 용도 |
| --- | --- |
| `koda-mcp-security-0.4.0-linux-amd64.tar.gz` | 이미지·설치기·진단기·Compose·문서·메타데이터 |
| `koda-mcp-security-0.4.0-linux-amd64.tar.gz.sha256` | 압축본 수신 후 검증 |
| 번들 내 `metadata/SHA256SUMS` | 압축 해제 후 내부 파일 검증 |
| 번들 내 SBOM·lock·wheel 해시·라이선스 고지 | 구성·출처 추적 |

실제 raw token, 토큰 digest, TLS 개인 키와 운영 설정은 반입물에 넣지 않습니다. 체크섬 파일은 승인된 별도 전달 경로의 해시와도 대조합니다. 폐쇄망에서 clone·pip 설치·docker build·registry 접근·compose pull은 필요 없습니다.

```bash
uname -m
docker version
docker info --format '{{.OSType}}/{{.Architecture}}'
docker compose version
```

설치기는 운영 호스트의 amd64 여부를 확인합니다. `--allow-emulation`은 연결망 ARM 빌드 PC의 검증용이며 실제 ARM 운영 호스트 지원을 뜻하지 않습니다.

## 2. 반입 후 한 번에 설치

두 반입 파일을 새 디렉터리에 복사한 뒤 Bash에서 실행합니다. 기존에 풀어둔 번들 위에 압축을 덮어 풀지 않습니다.

```bash
sha256sum -c koda-mcp-security-0.4.0-linux-amd64.tar.gz.sha256 && \
  tar -xzf koda-mcp-security-0.4.0-linux-amd64.tar.gz && \
  cd koda-mcp-security-0.4.0-linux-amd64 && \
  ./install.sh --persist-openwebui
```

설치기는 내부 체크섬, Docker·Compose·아키텍처·이미지 UID, 이미지 적재, 설정·마운트, Compose 유효성, KODA 기동·health, 인증 거부와 실제 여섯 MCP 도구 호출(압축 도구는 공용 토큰 거부 확인)을 검사합니다. 성공 단계와 Open WebUI 영구 네트워크·관리자 등록·실제 모델 호출의 남은 확인을 구분합니다.

### 2.1 입력과 옵션

| 값/옵션 | 설명 |
| --- | --- |
| `--origin https://chat.internal.example` | 실제 Open WebUI HTTPS Origin. 경로·끝 `/` 제외 |
| `--public-host koda-mcp:8766` | Open WebUI가 호출할 URL의 Host와 포트. 같은 호스트 직접 연결 기본값 |
| `--openwebui-container open-webui` | 실행 중인 실제 Open WebUI 컨테이너명 |
| `--persist-openwebui` | 기존 Compose를 확인해 추가 네트워크 override 생성·Open WebUI 서비스만 재생성 |
| `--config /실제/기존/koda_mcp.json` | 이전 수동 설치의 설정을 명시적으로 채택. 일치하는 원본 토큰 필요 |
| `--token-file /secure/koda-token` | 원본 토큰이 담긴 접근 제한 파일. 토큰을 명령 인자로 전달하지 않음 |
| `--non-interactive` | 자동화용. 필수 입력이 없으면 안내 후 실패 |
| `--skip-openwebui` | KODA만 설치. 클라이언트 네트워크·UI 연결은 별도 수행 |
| `--install-dir "$HOME/koda-mcp"` | 설치 루트 변경. `~` 대신 절대경로 사용 |
| `--project koda-mcp` | 기존 KODA Compose 프로젝트명과 일치시킬 때 사용 |

```bash
./install.sh --persist-openwebui \
  --origin https://chat.internal.example \
  --public-host koda-mcp:8766 \
  --openwebui-container open-webui \
  --token-file /secure/koda-token \
  --non-interactive
```

예시 주소와 경로는 그대로 복사하지 말고 실제 값으로 바꿉니다. 기존 KODA 프로젝트명은 다음 출력의 라벨로 확인합니다.

```bash
docker ps --format 'table {{.Names}}\t{{.Label "com.docker.compose.project"}}\t{{.Image}}'
```

### 2.2 설치 경로와 비밀값

기본 설치 루트는 `$HOME/koda-mcp`입니다. 릴리스는 `releases/0.4.0-<UTC시각>-<PID>`로 분리하며 `current`는 검증을 통과한 릴리스를 가리킵니다. 실행 정보는 `state.json`에 기록합니다. 설치 디렉터리에는 운영 JSON·Compose·진단기·헬퍼·릴리스 메타데이터만 복사합니다. 이미지 tar·wheelhouse·소스 전체를 릴리스마다 복제하지 않습니다. 설치와 연결 검증이 성공하면 사용하지 않는 구 이미지와 이전 릴리스를 자동 정리합니다.

- 운영 JSON: `$HOME/koda-mcp/current/config/koda_mcp.json` (실제 경로는 해당 릴리스의 `config/koda_mcp.json`), 컨테이너 UID/GID `10001:10001`, mode `0400` regular file.
- 신규 생성 원본 토큰: `$HOME/koda-mcp/client-token.txt`, 설치 사용자 소유 mode `0600`. 설치기는 값을 화면에 출력하지 않습니다.
- Open WebUI 네트워크 override: `$HOME/koda-mcp/openwebui-network.override.json` 및 설치기의 관련 메타데이터.

설정 JSON은 `public_host`, 정확한 HTTPS `allowed_origins`, 활성 토큰의 ID·SHA-256 digest만 가집니다. 원본 토큰이나 개인 키를 넣지 않습니다. JSON 주석·끝 쉼표·추가 필드는 허용하지 않습니다. 설치기는 기존 설정을 조용히 덮어쓰거나 기존 토큰을 자동 회전하지 않으며 기존 원본 토큰을 재사용해야 합니다. 이전 `current` 설치, 레거시 루트 `koda_mcp.json`, 같은 프로젝트의 실행 컨테이너 설정 마운트를 확인하며, 필요하면 `--config /실제/기존/koda_mcp.json --token-file /실제/원본토큰`으로 명시합니다. 기존 Compose를 확인할 수 없으면 안전한 기존 배포 채택을 중단하고 진단합니다. 이미 설치한 환경에 새 토큰을 넣어 인증이 달라졌다고 오인하지 않도록 합니다.

원본 토큰은 운영 서버의 신뢰할 수 있는 로컬 편집기/secret 저장소에서 확인해 Open WebUI 인증 입력란으로 옮깁니다. 채팅·스크린샷·셸 이력·로그에 남기지 않습니다. 서버 JSON의 digest나 토큰 ID를 클라이언트 토큰으로 사용하지 않습니다.

## 3. Docker 네트워크와 영구 연결

요청은 `브라우저 → Open WebUI 서버 → KODA /mcp` 순서입니다. Open WebUI 컨테이너 안의 `localhost`는 Open WebUI 자신입니다.

### 3.1 기본: 같은 호스트의 공유 내부 네트워크

Open WebUI URL은 `http://koda-mcp:8766/mcp`, KODA `public_host`는 `koda-mcp:8766`입니다. KODA 내부 네트워크는 `internal: true`를 유지합니다. 다른 모델 서버·DB·볼륨·기존 네트워크는 보존합니다.

`--persist-openwebui`는 실행 중인 컨테이너의 Compose 라벨·원본을 확인하여 네트워크를 추가하는 별도 override를 만들고, 합쳐진 Compose의 유효성을 검사한 뒤 **해당 Open WebUI 서비스만** 재생성합니다. 기존 Compose 내용을 삭제하거나 전체 스택을 내리지 않습니다. 운영 중 채팅은 일시 중단될 수 있습니다.

원본 Compose·서비스·경로를 확인할 수 없으면 실행 중 컨테이너 연결과 영구 설정을 구분해 수동 적용 대기 상태로 안내합니다. `docker network connect`만 성공한 경우 컨테이너 재생성 후 사라질 수 있으므로 영구 설정 완료로 기록하지 않습니다. 이후 Open WebUI 업그레이드·재생성은 생성된 `$HOME/koda-mcp/openwebui-compose.sh` 실행기를 사용해 설치기가 만든 override를 함께 적용해야 합니다. 원본 Compose만으로 실행하면 네트워크가 빠질 수 있으므로 실행기 적용을 기존 배포 운영 절차에도 반영합니다. 임의의 다른 재생성 명령까지 영구 연결을 보장하는 기능은 아닙니다.

수동 반영이 필요한 경우 기존 Open WebUI Compose의 **실제 서비스명과 기존 네트워크**에 아래 항목을 합칩니다. `default`는 기존 기본 네트워크를 사용하는 예시일 뿐입니다.

```yaml
services:
  open-webui:
    networks:
      - default
      - koda_mcp
networks:
  koda_mcp:
    external: true
    name: <설치기가 확인한 실제 KODA 내부 네트워크명>
```

기존 프로젝트·원본 Compose·추가 override를 함께 지정해 `docker compose config --quiet`를 먼저 실행한 뒤 `up -d --no-deps --pull never --no-build <실제 Open WebUI 서비스>`로 해당 서비스만 재생성합니다. KODA 네트워크가 먼저 있어야 합니다. 과거 장애 환경의 `koda-mcp_koda_internal`, `ssis-network`는 **당시 관찰값**이며 새 서버의 고정값으로 사용하지 않습니다.

설치기는 Compose 라벨의 원본 `--env-file` 경로도 보존하고 실행기에 포함합니다. 파일은 원래 위치에서 읽으며 번들·진단 결과에 복사하지 않습니다. 최초 배포 때 셸 환경변수로만 넘긴 값은 라벨에서 복원할 수 없습니다. 그런 배포는 해당 값을 원본 Compose의 관리되는 환경설정 파일로 옮긴 뒤 재생성 절차를 적용해야 합니다. 원본 파일·보간값을 확인할 수 없으면 자동 재생성 완료로 취급하지 않습니다.

### 3.2 선택: HTTPS 프록시 (개발자 PC·다른 호스트)

개발자 PC·다른 호스트에서 호출하려면 `deploy/nginx-mcp.conf.example`을 실제 FQDN·내부 CA 인증서에 맞춰 적용합니다. PC는 `https://<KODA_FQDN>/mcp`, Open WebUI는 기존 `http://koda-mcp:8766/mcp`를 그대로 사용합니다. Nginx가 외부 Host를 FQDN으로 고정 검사(불일치 421)한 뒤 KODA로는 `Host: koda-mcp:8766`을 보내므로 `public_host`는 `koda-mcp:8766`을 유지합니다. FQDN만 쓰도록 `public_host`를 바꾸면 Open WebUI 직접 연결이 421로 실패합니다. 같은 호스트 직접 연결만 쓰면 Nginx·TLS 설정이 필요 없습니다.

번들의 `patch.sh`가 아래 구성(이미지 적재, 설정 생성, 기동, 검증)을 자동으로 수행합니다. 수동으로 할 때만 다음을 참고합니다.

예시는 Nginx를 **컨테이너로 실행**하고 KODA 내부 네트워크(설치기가 확인한 실제 이름)와 443을 게시하는 기존 네트워크에 함께 붙이는 구성입니다. KODA 컨테이너에는 일반 bridge를 추가하지 않으므로 KODA의 외부 통신 차단은 유지됩니다. `proxy_pass`의 `koda-mcp`는 Nginx 기동 시 한 번 해석되므로 KODA를 먼저 기동합니다. KODA 재생성 후 IP가 바뀌면 Nginx를 reload합니다.

```yaml
services:
  koda-mcp-proxy:
    image: <조직 승인 Nginx 이미지>
    ports:
      - "443:443"
    volumes:
      - ./nginx-mcp.conf:/etc/nginx/conf.d/koda-mcp.conf:ro
      - ./tls:/etc/nginx/tls:ro
    networks:
      - edge
      - koda_mcp
networks:
  edge: {}
  koda_mcp:
    external: true
    name: <설치기가 확인한 실제 KODA 내부 네트워크명>
```

호스트 Nginx를 쓰려면 실제 `127.0.0.1:8766` 포트 게시가 성공했는지 확인한 뒤 `proxy_pass`를 `http://127.0.0.1:8766/mcp`로 바꿉니다. Compose에 ports가 있거나 `ss`에 보이지 않는다는 사실만으로 성공/실패를 판정하지 않습니다. 내부 네트워크 구성에서는 호스트 포트가 실제로 공개되지 않을 수 있습니다.

Nginx에서 `/mcp`만 전달하고 `/healthz`와 다른 경로는 404로 유지합니다. 설정 검사 `nginx -t` 후 운영 절차에 따라 반영합니다. 예시 `proxy_read_timeout`은 150초입니다. Nginx 컨테이너의 `127.0.0.1`은 Nginx 자신입니다.

Open WebUI도 HTTPS URL로 등록하는 경우에만 컨테이너에 실제 내부 CA 파일을 읽기 전용으로 마운트하고 사용하는 Open WebUI 버전의 `AIOHTTP_CLIENT_SESSION_TOOL_SERVER_SSL` 또는 `AIOHTTP_CLIENT_SSL_CERT_FILE`을 설정합니다. 예시 경로가 아닌 실제 컨테이너 내부 경로를 사용합니다. 올바른 CA·hostname은 성공하고 잘못된 CA·hostname은 실패하는지 확인합니다. TLS 검증이나 전역 SSRF 보호를 끄지 않습니다. [공식 SSL 환경변수](https://docs.openwebui.com/reference/env-configuration/)

### 3.3 PC 클라이언트 토큰

PC 클라이언트는 Open WebUI 토큰을 공유하지 않고 사용자·용도별 토큰을 따로 받습니다. 토큰 ID가 감사 로그에 남고 개별 폐기(`enabled: false`)가 가능합니다.

1. 운영 서버에서 원본 토큰과 digest를 만듭니다. 원본 토큰은 사용자에게 승인된 secret 전달 경로로만 넘깁니다.

   ```bash
   umask 077; python3 -c 'import secrets;print(secrets.token_urlsafe(48))' > pc-token
   printf %s "$(cat pc-token)" | sha256sum
   ```

2. 운영 `config/koda_mcp.json`의 `tokens`에 항목을 추가합니다. ID에는 공백을 넣지 않고 ID·digest는 중복되지 않아야 합니다. 파일은 UID `10001:10001`, mode `0400`을 유지합니다.

   ```json
   {"id": "pc-user01", "token_sha256": "<위 sha256 64자리>", "enabled": true}
   ```

3. 설정은 기동 시 한 번 읽으므로 KODA 컨테이너를 재시작합니다. 기존 Open WebUI 연결이 계속 동작하는지 함께 확인합니다.

PC에는 내부 CA를 신뢰 저장소에 등록하고 MCP 클라이언트에 URL과 헤더를 설정합니다. TLS 검증을 끄거나 query token을 쓰지 않습니다.

```json
{
  "mcpServers": {
    "koda": {
      "type": "http",
      "url": "https://<KODA_FQDN>/mcp",
      "headers": {"Authorization": "Bearer <PC 원본 토큰>"}
    }
  }
}
```

CLI·IDE MCP 클라이언트는 Origin을 보내지 않으므로 `allowed_origins` 변경이 필요 없습니다. 브라우저에서 실행되는 클라이언트는 Origin을 보내며, 그 Origin이 `allowed_origins`의 정확한 HTTPS Origin이 아니면 403입니다.

### 3.4 Open WebUI API 키로 PC 인증

PC 사용자가 자기 Open WebUI API 키(`sk-…`)를 Bearer로 보내게 하려면 `patch.sh`에 `--openwebui-url http://<Open WebUI 컨테이너>:8080`을 더합니다. KODA는 등록 토큰과 맞지 않는 `sk-` 키를 그 URL의 Open WebUI에 물어 사용자와 역할(기본 `admin`, `user`)을 확인하고, 감사 로그에 `openwebui:<사용자 ID>`를 남깁니다. Open WebUI에서 API 키 사용과(0.6.37 이상) 사용자 API 키 권한을 켜야 합니다. 같은 설정으로 Open WebUI 연결의 Auth를 `Session`으로 바꾸면 채팅 도구 호출도 사용자별로 감사됩니다. PC가 모두 API 키로 옮겨 가면 `--remove-pc-token`으로 공용 PC 토큰을 지웁니다. 자세한 동작·제한은 [0.3.2](../docs/RELEASE-0.3.2.ko.md)·[0.3.3 릴리스 안내](../docs/RELEASE-0.3.3.ko.md)를 봅니다.

## 4. Open WebUI 연결

설치기는 Open WebUI 관리 DB에 연결을 자동 등록하지 않습니다. 네이티브 MCP는 Open WebUI v0.6.31 이상에서 지원합니다. 설치 버전의 관리자 **Connections / Integrations → External Tool Servers**에서 추가합니다. 메뉴 번역·배치는 버전별로 확인합니다. [공식 MCP 안내](https://docs.openwebui.com/features/extensibility/mcp/)

| 항목 | 입력 |
| --- | --- |
| 이름/ID | 예: `KODA Security` / `koda_mcp`. 서버 토큰 ID와 별개 |
| Type | MCP (Streamable HTTP) |
| Server URL | 직접 연결 `http://koda-mcp:8766/mcp`, 또는 운영 HTTPS URL |
| Auth | Bearer. `--openwebui-url`을 설정했다면 `Session`도 가능(사용자별 감사, 0.3.4) |
| Key / Token | Bearer일 때 전용 **원본 토큰만**. `Bearer ` 접두어·digest 제외 |
| Function Name Filter List | 비움. 제한하면 아래 여섯 도구 모두 포함 |
| Access | 실제 사용할 사용자·그룹에 접근 권한 부여 |

```text
koda_preflight,koda_get_security_guidance,koda_scan_changed_files,koda_compare_changed_files,koda_generate_security_report,koda_scan_uploaded_archive
```

저장·연결 검증 후 **여섯 도구**가 모두 보여야 합니다. 빈 함수 필터에서 등록/호출이 실패할 때만 쉼표 하나 `,`를 넣고 저장·새로고침·새 채팅 순서로 재확인합니다. 이는 공식 문서의 빈 필터 파싱 문제 우회이며 명시적 도구명 목록과 다른 설정입니다. 연결을 활성화하고 새 채팅에서 도구를 선택합니다. 모델별 기본 도구를 쓰는 경우 해당 모델 설정도 확인합니다. 화면에서 ID 접두어가 붙거나 길이에 따라 도구명이 줄어들 수 있습니다. [공식 필터·도구명 설명](https://docs.openwebui.com/features/extensibility/mcp/#function-name-filter-list)

도구 목록이 보여도 실제 모델이 호출하지 않으면 해당 모델의 구조화된 tool calling·채팅 도구 활성화·사용자 권한을 확인합니다. [공식 도구 안내](https://docs.openwebui.com/features/extensibility/plugin/tools/)

### 4.1 검사 전 확인·실제 검사·보고서 확인

`koda_preflight`에 파일의 상대 경로와 선택적인 `size_bytes`만 보냅니다. 예를 들어 `{"files":[{"path":"service/package.json"}]}`을 보내면 같은 폴더의 잠금 파일을 참고용으로 추가할지 안내합니다. `ready`는 제출 메타데이터가 입력 조건에 맞는다는 뜻입니다. 실제 검사 대상·참고 파일의 전체 텍스트는 다음 요청에서 보냅니다.

파일 첨부가 RAG 발췌문으로 바뀌면 전체 파일 검사가 아닙니다. 먼저 작은 샘플의 **경로와 전체 내용**을 직접 전달합니다. KODA는 사용자 PC·Open WebUI 업로드 폴더·GitLab을 자동 탐색하지 않습니다.

```text
KODA의 koda_scan_changed_files를 실제 호출해 아래 전체 파일을 점검해줘.
standard는 sw-dev-security-49로 하고 실제 호출 결과와 미검사 범위를 보여줘.
경로: app.py
내용:
from flask import Flask
app = Flask(__name__)
app.run(debug=True)
```

위 코드는 검사할 문자열이며 실행하지 않습니다. 호출 상세에서 `files`, `execution_status`, `received_file_count`, `coverage_gaps`, `unevaluated_files`, `findings_truncated`를 확인합니다. 상세 응답에는 설정을 관찰한 위치가 표시됩니다. 이 근거는 실제 런타임 동작이나 함수 간 흐름을 확인한 것이 아닙니다. 마지막 줄을 `app.run(debug=False)`로 바꾼 전후 전체 파일을 제출해 `koda_compare_changed_files`를 호출하고, `koda_generate_security_report`의 Markdown·HTML 응답도 확인합니다. [입력·응답 예제](../README.ko.md#수정-전후-비교점검-보고서-api)

`detail=summary`는 발견사항·본문을 의도적으로 생략한 요약이며 0건이 아닙니다. 단일 검사 요약은 `next_action`으로 다음 조치를 안내합니다. 보고서 본문이 필요하면 `detail=report`로 비교 요약과 본문을 받습니다. 비교는 `new`, `persistent`, `moved`, `not_detected`, `needs_review`, `incomparable`을 구분하며 미탐지는 해결 증명이 아닙니다. 실패·미검사·잘림을 해결로 처리하지 않습니다.

`format=html`, `report_status=ready`이면 `report`를 `report.html`에, `report_detail`을 `report-detail.html`에 UTF-8로 저장합니다. 두 파일을 Linux의 같은 폴더에 놓고 `report.html`부터 열면 양방향 링크를 사용할 수 있습니다. Markdown은 기존처럼 `report` 한 개입니다. `omitted`는 요약 요청으로 렌더링을 건너뛴 경우, `too_large`는 응답 한도로 본문을 제공하지 못한 경우입니다. 후자는 검사 범위를 줄여 재요청합니다.

### 4.2 결과 카드와 대체 표시

단일 검사·비교·보고서는 외부 자원 없이 표시할 수 있는 `ui://koda/results.html` 리소스를 제공합니다. MCP Apps를 지원하는 호스트는 구조화 결과를 카드로 표시할 수 있습니다. 파일 저장은 호스트가 지원할 때만 사용할 수 있습니다. 설치 대상의 Open WebUI와 브라우저에서 표시·저장 가능 여부를 따로 확인합니다. 카드가 없으면 기존 구조화 결과와 텍스트를 사용하고, 보고서 본문은 위 파일명으로 직접 저장합니다.

### 4.3 시간 제한

단일 검사는 최대 60초입니다. 비교·보고서는 양쪽 입력 선검증 후 한 슬롯에서 두 검사를 순차 실행하며 대기 포함 전체 검사 예산은 기본·최대 120초입니다. 정리·보고서 렌더링·모델 답변에는 별도 시간이 들 수 있습니다. 비교 대기는 기본 2초·최대 10초, 대기 요청 최대 4건이며 자리를 얻지 못하면 `busy`입니다. 단일 검사도 최대 2초 기다린 뒤 `busy`입니다. 설치기는 Docker CPU가 2개 이상이면 검사 2건을 동시에 실행합니다(CPU 2개, `runtime.env`의 `KODA_MCP_CPUS=2`). CPU가 1개면 1건입니다.

Open WebUI의 `MCP_INITIALIZE_TIMEOUT`은 초기 연결용이고 `AIOHTTP_CLIENT_TIMEOUT_TOOL_SERVER`는 실제 도구 실행 응답용입니다. 비교·보고서 사용 시 실제 실행 시간을 고려해 후자와 프록시 제한을 조정합니다. 예를 들어 실행 응답 180초·프록시 150초를 적용할 수 있으며 설치 버전 지원 여부와 현재 값을 확인합니다. 초기화 시간만 늘려 장시간 검사 문제를 해결하려 하지 않습니다. [공식 timeout 환경변수](https://docs.openwebui.com/reference/env-configuration/)

## 5. 진단과 과거 오류 대응

번들 루트에서 실행합니다. 설치기는 Docker daemon 전역 설정을 바꾸지 않으며 진단기는 읽기 전용입니다.

```bash
./doctor.sh --install-dir "$HOME/koda-mcp"
```

| 증상 | 원인 확인·조치 |
| --- | --- |
| 이름 해석 실패/연결 거부 | Open WebUI 기준 공유 내부 네트워크·KODA health·URL 확인. 컨테이너 안 `localhost` 오사용 확인 |
| 인증 없는 `/mcp`가 401 | 네트워크·Host를 통과한 정상 인증 거부. 인증 성공/실제 도구 호출과 구분 |
| 421 | URL의 Host·포트를 `public_host`와 정확히 일치 |
| 유효한 토큰 요청이 401 | 원본 토큰과 서버 digest·enabled 확인. 전용 Bearer 입력란에 접두어·ID를 넣지 않음 |
| 403 | 요청 Origin이 있으면 정확한 HTTPS `allowed_origins`와 대조 |
| 404/400 | 정확히 `/mcp`. `/mcp/`·쿼리 문자열·프록시 재작성 확인 |
| `configuration is unavailable`/mount | JSON 파일명·절대경로·regular file·심볼릭 링크 여부 확인. `~`/상대경로 혼동 방지 |
| `owner-readable mode 0400` | 설정 파일만 10001:10001 / 0400. 계정 UID 변경·666/777 금지 |
| JSON/unknown fields 오류 | UTF-8·필수 키·Origin·토큰 digest·boolean 확인. 주석·끝 쉼표·추가 키 제거 |
| Restarting 반복 | KODA만 stop 후 설정 사전 검사·로그 확인. 정상 검증 뒤 재생성 |
| sudo 이후 Compose 변수 누락 | 설치기의 절대경로·환경파일/명령 사용. 새 터미널에서 임시 셸 함수가 남아 있다고 가정하지 않음 |
| `No such image` | load 결과·릴리스 이미지 태그 대조. pull/build로 우회하지 않음 |
| `No public port`/호스트 curl 실패 | 직접 내부 연결에서는 예상 가능. 컨테이너 내부 health와 Open WebUI→KODA 요청 확인 |
| `unknown url type` | health URL은 `http://127.0.0.1:8766/healthz` 전체 입력 |
| inspect 필드 오류 | `.State.ExitCode`가 올바름. `.State.ExitCeode` 오타 수정 |
| TLS 오류/`curl (77)` | 실제 CA 경로·마운트·hostname·체인 확인. 예시 `/path/to/...` 사용 금지 |
| `nginx: command not found` | 직접 Docker 연결은 Nginx 불필요. HTTPS 경로 선택 시만 조직 설치 패키지 별도 준비 |
| `^[[200~sudo` 오류 | 붙여넣기 제어문자 혼입. Ctrl+C 뒤 명령을 다시 입력 |
| 목록/호출 실패 | MCP 타입·원본 토큰·함수 필터·접근 권한 확인, 빈 필터 오류일 때 `,` 우회 |
| 모델이 호출하지 않음 | 새 채팅 도구 활성화·모델 tool calling·실제 인자 확인 |
| 재생성 후 연결 소실 | 생성된 `openwebui-compose.sh` 실행기로 원본 Compose와 override를 함께 적용했는지 확인 |
| busy/timed_out/failed | 입력 한도·검사별 시간·클라이언트/프록시 제한 확인. 완료로 보고하지 않음 |

수동 내부 health와 상태 확인 예시는 다음과 같습니다. 실제 컨테이너 ID는 설치기/진단기 출력 또는 프로젝트 라벨로 찾습니다.

```bash
docker inspect --format '{{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} restart={{.RestartCount}}' <KODA_CONTAINER>
docker exec <KODA_CONTAINER> python -c 'from urllib.request import urlopen; print(urlopen("http://127.0.0.1:8766/healthz", timeout=2).read().decode())'
docker logs --tail=100 <KODA_CONTAINER>
```

예시 `<KODA_CONTAINER>`를 그대로 붙여넣지 않습니다. JSON 전체·토큰·검사 소스 대신 실패 메시지와 파일 권한/컨테이너 상태만 기록합니다. `/healthz`는 내부 확인용이며 프록시의 404는 정상입니다. Open WebUI의 오프라인 모드는 네트워크 격리 장치가 아니므로 실제 폐쇄망 경계는 Docker·호스트·조직망 정책으로 유지합니다.

## 6. 재실행·업그레이드·성공 후 용량 정리

업그레이드도 새 반입 디렉터리에서 외부 해시를 검증하고 같은 설치 루트·**기존 Compose 프로젝트명**으로 `install.sh`를 실행합니다. 기존 설정·토큰을 재사용하고 자동으로 토큰을 회전하지 않습니다. 별도 백업을 만들거나 이전 버전을 장기 보관할 필요는 없습니다.

정리는 KODA health, 인증된 여섯 MCP 도구 호출(압축 도구는 공용 토큰 거부 확인), Open WebUI 연결 검사(연결 옵션 사용 시), 새 릴리스 활성화가 모두 성공한 뒤 실행합니다. 그전까지 기존 실행 이미지와 설정은 유지해 설치 도중 실패하면 이전 KODA 실행을 복구할 수 있게 합니다. 검증 실패 시 용량 정리를 실행하지 않습니다. Open WebUI에서 이미 수행한 재생성·변경은 KODA 복구와 구분합니다.

성공 후 자동 정리 범위는 다음과 같습니다.

- 같은 KODA 이미지 저장소의 구 이미지·태그와 기존 배포에서 확인한 이미지 중 사용하지 않는 항목.
- 설치 루트의 관리되는 이전 릴리스와 설치 중에만 사용한 임시 복구 파일.
- 현재 설정·토큰·실행 이미지·진단기와 Open WebUI 실행기는 계속 사용합니다.

실행 중이거나 정지된 다른 컨테이너가 참조하는 이미지·설치 파일은 보호합니다. 이미지 삭제는 강제 옵션 없이 수행하며 전역 `prune`, 빌드 캐시·볼륨·다른 서비스 삭제는 수행하지 않습니다. 삭제·보호·실패 결과는 설치 루트의 `cleanup-result.json`에서 확인합니다. 정리 일부가 실패해도 검증을 통과한 새 서비스는 유지됩니다.

Docker 이미지는 레이어를 공유하므로 삭제한 이미지의 표시 크기를 그대로 회수 용량으로 계산하지 않습니다. 정리 로그의 파일 크기와 `docker system df` 결과를 확인합니다. 성공 후에는 이전 버전으로 되돌릴 파일이 남지 않을 수 있습니다. 재설치할 때는 원본 반입 번들을 사용합니다. 반입 압축파일·추출본은 설치 루트와 별도로 관리하므로 반입 매체의 정리 절차에 따라 삭제할 수 있습니다.

## 7. 응답 해석과 운영 기록

기본 기준은 `sw-dev-security-49`이며 `all`은 명시 요청할 때만 씁니다. line-level finding마다 줄·마스킹 문제 코드·기준·사유·권고조치를 보존합니다. `direct_control`과 `related_category` 매핑은 설명 근거이며 형식적 위반/준수 판정이 아닙니다.

검사 대상·참고 파일은 버전당 합계 최대 20개, 파일당 UTF-8 512 KiB, 단일 요청 내용 합계 5 MiB입니다. 비교·보고서는 양쪽 내용 합계 5 MiB입니다. 참고 파일은 문맥에만 쓰이며 자체 검사는 하지 않습니다. 파일명 변경은 명시적 `path_mappings`로 제공하고 반복 코드 대응이 모호하면 `needs_review`를 보존합니다. 한 줄이 2,000바이트를 넘으면 해당 파일은 검사 제외되며 결과 최대 200건·잘림 상태를 확인합니다.

`completed`는 실행 완료이며 안전·준수 보장이 아닙니다. `partial`은 검사 가능한 범위만 수행한 결과입니다. `unevaluated_files[].scope`는 검사 종류별 제외를 나타내며 비교도 검사 종류별로 가능한 결과를 보존합니다. `coverage_gaps`, `findings_truncated`, 실패·timeout·busy를 보고서에 유지합니다. 서버는 요청별 임시 파일을 정리하고 저장소·이전 검사 이력을 읽거나 저장하지 않습니다. 보고서 본문은 응답 문자열이며 서버 파일 저장소가 아닙니다.

단계·파일별 시간과 워커 최대 RSS는 `performance`/`performance_ms`로 확인합니다. LLM 도구 선택·답변 생성 시간과 구분합니다. 원본 코드와 파일 경로는 운영 성능 로그에 남기지 않습니다.

설치 완료 기록에는 압축본 해시, 이미지 ID, 프로젝트명, health·진단 결과, Open WebUI 영구 연결 상태, 여섯 도구 목록, 실제 도구 호출 결과를 남깁니다. 내부 CA·Open WebUI 결과 카드·브라우저 파일 저장·실제 모델 호출은 배포 대상에서 직접 확인한 결과만 기록합니다. 확인하지 못한 항목은 `UNVERIFIED`로 남깁니다.

## 8. 연결망에서 새 반입본 생성

연결망 빌드 PC에서 Linux amd64/Python 3.12 wheel, digest 고정 베이스 이미지와 SBOM 도구를 준비합니다. Mac ARM에서도 amd64 build/emulation 검증을 할 수 있으나 운영 대상은 Linux amd64입니다.

```bash
pip download --require-hashes -r requirements-linux-amd64-py312.lock \
  --dest wheelhouse --only-binary=:all: \
  --platform manylinux2014_x86_64 --platform any \
  --python-version 3.12 --implementation cp
WHEELHOUSE_DIR="$PWD/wheelhouse" scripts/build_airgap.sh dist
scripts/verify_airgap.sh dist/koda-mcp-security-0.4.0-linux-amd64.tar.gz
```

빌드는 `--network=none`으로 수행하고 이미지 아키텍처·실행 UID, 메타데이터·Compose, 내부 네트워크 외부 TCP/DNS 차단을 검증합니다. 검증 결과를 읽은 후 반입합니다. 최신 기능은 [릴리스 안내](../docs/RELEASE-0.4.0.ko.md)를 따릅니다. 공식 Open WebUI MCP·SSL·timeout 설명은 2026-10-21에 확인했으며 실제 설치 버전에 지원되는 설정을 적용합니다.
