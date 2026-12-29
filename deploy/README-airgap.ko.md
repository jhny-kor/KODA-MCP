# KODA MCP 0.4.0 폐쇄망 설치·연결·운영

[빠른 설치](../docs/AIRGAP-QUICKSTART.ko.md) · [0.4.0 릴리스 안내](../docs/RELEASE-0.4.0.ko.md) · [GitHub 다운로드](https://github.com/jhny-kor/KODA-MCP/releases/tag/v0.4.0)

Open WebUI에는 인증된 **Streamable HTTP 서버**를 설치합니다. GitHub 릴리스에서 이름이 `koda-mcp-security-`로 시작하는 Linux amd64 번들과 그 체크섬을 선택하세요. 공개 GHCR 이미지와 `koda-mcp-stdio-*` 압축 파일은 로컬 표준 입출력용입니다. PyPI의 패키지 설명 개정은 이 서버·설치기 버전에 영향을 주지 않습니다.

## 1. 대상과 반입물

운영 대상은 **Linux amd64 / Python 3.12 이미지**입니다. Docker Engine, Docker Compose v2, Bash·tar·SHA-256 도구가 미리 설치되어 있어야 합니다. 호스트에 Python·pip를 설치할 필요는 없습니다. 일반 사용자로 실행하며 필요한 Docker·파일 소유권 작업에만 sudo를 사용합니다. 사용자 계정 자체의 UID는 바꾸지 않습니다. Open WebUI·LLM·Docker와 TLS 인증서는 번들에 포함하지 않습니다.

| 파일 | 용도 |
| --- | --- |
| `koda-mcp-security-0.4.0-linux-amd64.tar.gz` | KODA·Nginx 이미지, 설치기·패치·진단기, Compose, 문서·소스·wheel·메타데이터 |
| `koda-mcp-security-0.4.0-linux-amd64.tar.gz.sha256` | 압축본 수신 후 검증 |
| 번들 내 `metadata/SHA256SUMS` | 압축 해제 후 내부 파일 검증 |
| 번들 내 서버·프록시 SBOM, lock, 소스·wheel 해시, 라이선스 고지 | 구성·출처 추적 |

실제 raw token, 토큰 digest, TLS 개인 키와 운영 설정은 반입물에 넣지 않습니다. 체크섬 파일은 승인된 별도 전달 경로의 해시와도 대조합니다. 폐쇄망에서 clone·pip 설치·docker build·registry 접근·compose pull은 필요 없습니다.

```bash
uname -m
docker version
docker info --format '{{.OSType}}/{{.Architecture}}'
docker compose version
```

설치기는 운영 호스트의 amd64 여부를 확인합니다. `--allow-emulation`은 연결망 ARM 빌드 PC의 검증용이며 실제 ARM 운영 호스트 지원을 뜻하지 않습니다.

## 2. 반입 후 한 번에 설치

두 반입 파일을 새 디렉터리에 복사한 뒤 [빠른 설치의 승인 해시 확인](../docs/AIRGAP-QUICKSTART.ko.md#1-반입-파일-선택과-검증)을 마칩니다. 기존에 풀어둔 번들 위에 덮어쓰지 마세요. 아래는 Open WebUI와 직접 연결하는 예입니다. 개발자 PC용 HTTPS 프록시도 구성한다면 압축 해제 후 마지막 줄의 `install.sh` 대신 [3.2절](#32-https-프록시로-pc-연결)의 `patch.sh`를 사용합니다. 업그레이드 전에는 [자동 정리와 복구 범위](#6-업그레이드와-자동-정리)를 확인하세요.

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
| `--origin https://chat.internal.example` | 브라우저에서 보는 실제 Open WebUI HTTPS Origin. 경로·끝 `/` 제외. 사용자 인증에 사용하는 내부 주소와 구분 |
| `--public-host koda-mcp:8766` | Open WebUI가 호출할 URL의 Host와 포트. 같은 호스트 직접 연결 기본값 |
| `--openwebui-container open-webui` | 실행 중인 실제 Open WebUI 컨테이너명 |
| `--persist-openwebui` | 기존 Compose를 확인해 추가 네트워크 override 생성·Open WebUI 서비스만 재생성 |
| `--config /실제/기존/koda_mcp.json` | 이전 수동 설치의 설정을 명시적으로 채택. 일치하는 원본 토큰 필요 |
| `--token-file /secure/koda-token` | 원본 토큰을 담은 일반 파일. 권한 `0600`, 최대 4,096바이트. 공백 없는 인쇄 가능 ASCII 32자 이상 |
| `--non-interactive` | 신규 설치에는 `--origin`과 `--token-file` 모두 필요. sudo 사용 시 미리 인증 필요 |
| `--skip-openwebui` | KODA만 설치. 클라이언트 네트워크·UI 연결은 별도 수행. `--persist-openwebui`와 함께 쓸 수 없음 |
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

기본 설치 루트는 `$HOME/koda-mcp`입니다. 릴리스는 `releases/0.4.0-<UTC시각>-<PID>`로 분리하며 `current`는 검증을 통과한 릴리스를 가리킵니다. 실행 정보는 `state.json`에 기록합니다. 설치 디렉터리에는 운영 JSON·Compose·진단기·헬퍼·릴리스 메타데이터만 복사합니다. 이미지 tar·wheelhouse·소스 전체를 릴리스마다 복제하지 않습니다. 진단 결과는 `current/probe-result.json`에서 확인합니다. 설치와 연결 검증이 성공하면 사용하지 않는 구 이미지와 이전 릴리스를 자동 정리합니다.

| 기본 경로 | 관리 방법 |
| --- | --- |
| `$HOME/koda-mcp/current/config/koda_mcp.json` | 실제 릴리스의 `config/koda_mcp.json`. UID/GID `10001:10001`, 권한 `0400`인 일반 파일 |
| `$HOME/koda-mcp/client-token.txt` | 설치 사용자 소유, 권한 `0600`. 설치기·진단기가 사용하는 원본 서비스 토큰 |
| `$HOME/koda-mcp/openwebui-network.override.json` | 원본 Compose를 확인해 생성한 추가 네트워크 설정 |

운영 JSON은 UTF-8이며 최대 64 KiB입니다. 필수 키는 `public_host`, `allowed_origins`, `tokens`이고 선택 키는 [사용자 인증용 `openwebui_api_keys`](#34-open-webui-사용자-인증)입니다. 각 토큰 항목에는 ID, SHA-256 해시와 사용 여부만 넣습니다. 사용 설정된 토큰이 최소 하나 필요합니다. 원본 토큰·개인 키·주석·끝 쉼표·알 수 없는 키는 넣지 마세요.

설치기는 이전 `current`의 설정을 우선 확인합니다. 해당 설정이 없으면 `--config`, 설치 루트의 레거시 `koda_mcp.json`, 기존 컨테이너에 마운트된 설정 순서로 찾습니다. 수동 배포를 인계할 때는 필요에 따라 `--config /실제/기존/koda_mcp.json --token-file /실제/원본토큰`을 지정합니다. 실행 중인 레거시 배포의 원본 Compose를 확인할 수 없으면 인계를 중단합니다.

기존 배포는 Host, 허용 Origin과 원본 토큰을 유지합니다. 기존 설정과 다른 `--public-host`, 등록되지 않은 `--origin`, 활성 토큰 해시와 일치하지 않는 원본은 거부합니다. 이미 `client-token.txt`가 있다면 `--token-file`의 파일 내용도 일치해야 합니다.

원본 토큰은 운영 서버의 신뢰할 수 있는 로컬 편집기/secret 저장소에서 확인해 Open WebUI 인증 입력란으로 옮깁니다. 채팅·스크린샷·셸 이력·로그에 남기지 않습니다. 서버 JSON의 digest나 토큰 ID를 클라이언트 토큰으로 사용하지 않습니다.

## 3. Docker 네트워크와 영구 연결

요청은 `브라우저 → Open WebUI 서버 → KODA /mcp` 순서입니다. Open WebUI 컨테이너 안의 `localhost`는 Open WebUI 자신입니다.

### 3.1 같은 호스트의 공유 내부 네트워크

Open WebUI에 등록할 KODA URL은 `http://koda-mcp:8766/mcp`, KODA `public_host`는 `koda-mcp:8766`입니다. KODA 내부 네트워크는 `internal: true`를 유지합니다. 다른 모델 서버·DB·볼륨·기존 네트워크는 보존합니다.

`--persist-openwebui`는 실행 중인 컨테이너의 Compose 라벨·원본을 확인하여 네트워크를 추가하는 별도 override를 만들고, 합쳐진 Compose의 유효성을 검사한 뒤 **해당 Open WebUI 서비스만** 재생성합니다. 기존 Compose 내용을 삭제하거나 전체 스택을 내리지 않습니다. 운영 중 채팅은 일시 중단될 수 있습니다.

설치기 종료 안내와 `state.json`의 `openwebui_status`를 확인합니다.

| 상태 | 다음 작업 |
| --- | --- |
| `compose_launcher_required` | 생성된 `$HOME/koda-mcp/openwebui-compose.sh` 실행기로 이후 재배포에도 같은 override를 적용합니다. |
| `live_attachment_persistence_pending` | 현재 컨테이너 연결만 확인했습니다. 재생성 전에 기존 배포 설정에 네트워크를 반영합니다. |
| `skipped` | `--skip-openwebui`로 연결 확인을 건너뛰었습니다. 실제 접근 경로를 따로 확인합니다. |

Compose 라벨을 찾을 수 없으면 현재 연결만 유지될 수 있습니다. 라벨은 있으나 원본 파일 또는 명시된 환경 파일이 없으면 `--persist-openwebui`를 사용한 설치가 중단될 수 있습니다. 이후 원본 Compose만으로 재배포하면 추가 네트워크가 빠질 수 있습니다.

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

기존 프로젝트·원본 Compose·추가 override를 함께 지정해 `docker compose config --quiet`를 먼저 실행한 뒤 `up -d --no-deps --pull never --no-build <실제 Open WebUI 서비스>`로 해당 서비스만 재생성합니다. KODA 네트워크가 먼저 있어야 합니다. 실제 네트워크명은 설치 루트의 `state.json`에서 `network` 값을 확인합니다.

설치기는 Compose 라벨의 원본 `--env-file` 경로도 보존하고 실행기에 포함합니다. 파일은 원래 위치에서 읽으며 번들·진단 결과에 복사하지 않습니다. 최초 배포 때 셸 환경변수로만 넘긴 값은 라벨에서 복원할 수 없습니다. 그런 배포는 해당 값을 원본 Compose의 관리되는 환경설정 파일로 옮긴 뒤 재생성 절차를 적용해야 합니다. 원본 파일·보간값을 확인할 수 없으면 자동 재생성 완료로 취급하지 않습니다.

### 3.2 HTTPS 프록시로 PC 연결

개발자 PC·다른 호스트에서 접근할 때는 조직의 DNS와 인증서, 허용 포트를 준비합니다. 같은 호스트에서 Open WebUI만 연결한다면 프록시는 선택 사항입니다. 번들의 `patch.sh`는 먼저 `install.sh`로 KODA를 설치하거나 재생성하고, 이어서 PC 인증, Nginx 기동과 프록시 검증을 수행합니다.

```bash
./patch.sh --persist-openwebui \
  --fqdn koda-mcp.corp.example \
  --tls-cert /secure/koda-mcp.crt --tls-key /secure/koda-mcp.key \
  --ca-file /secure/corp-ca.pem \
  --openwebui-container open-webui --openwebui-url http://open-webui:8080
```

- 필수 옵션은 `--fqdn`, `--tls-cert`, `--tls-key`입니다. 인증서와 키는 일반 PEM 파일을 사용합니다. `--ca-file`을 생략하면 점검기는 `--tls-cert` 파일을 신뢰 목록으로 사용합니다. 내부 CA가 발급했다면 해당 CA 체인을 명시하세요.
- 개발자 PC의 URL은 `https://<KODA_FQDN>/mcp`입니다. 호스트의 기본 443 포트가 사용 중이면 `--https-port 8443`처럼 지정하고 PC URL에도 포트를 추가합니다. 프록시는 호스트 포트를 게시하므로 방화벽에서 접근 대상을 제한하세요.
- 기본 내부 URL은 `http://koda-mcp:8766/mcp`로 유지합니다. Nginx는 요청 호스트명이 지정한 FQDN과 다르면 421을 반환하고, KODA로 전달할 Host를 현재 설정의 `public_host`로 고정합니다. 기본값은 `koda-mcp:8766`입니다.
- `--openwebui-url`은 선택 사항입니다. 이 옵션은 KODA가 개인 키와 세션을 확인할 때 사용할 Open WebUI 주소를 설정합니다. [인증 경로와 권한](#34-open-webui-사용자-인증)을 먼저 확인하세요.
- `$HOME/koda-mcp/proxy-probe-result.json`에는 내부 네트워크에서 프록시의 443 포트로 확인한 인증서, HTTP 경계, 도구 목록과 샘플 검사 결과가 남습니다. PC의 DNS·방화벽·CA 신뢰와 호스트에 게시한 포트는 실제 PC에서 별도로 확인합니다.

수동 구성에는 번들의 `deploy/proxy-compose.yaml`과 `deploy/nginx-mcp.conf.example`을 참조합니다. Nginx 예제의 `koda-mcp.internal.example`을 실제 FQDN으로 바꾸고 인증서·키 파일명과 `proxy_set_header Host`를 확인하세요. 아래는 네트워크 연결 예시입니다. Nginx만 포트 게시용 네트워크와 KODA 내부 네트워크에 함께 연결합니다. 기본 설정은 Docker DNS `127.0.0.11`을 사용해 `koda-mcp`를 다시 조회합니다. DNS 캐시 유효 시간은 10초입니다.

```yaml
services:
  koda-mcp-proxy:
    image: <조직 승인 Nginx 이미지>
    ports:
      - "443:443"
    volumes:
      - ./nginx-mcp.conf:/etc/nginx/conf.d/default.conf:ro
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

호스트 Nginx를 쓰려면 실제 `127.0.0.1:8766` 포트 게시가 성공했는지 확인한 뒤 Docker용 `resolver`·`set $koda_upstream`을 제거하고 `proxy_pass`를 `http://127.0.0.1:8766/mcp`로 바꿉니다. Compose에 ports가 있거나 `ss`에 보이지 않는다는 사실만으로 성공/실패를 판정하지 않습니다. 내부 네트워크 구성에서는 호스트 포트가 실제로 공개되지 않을 수 있습니다.

Nginx에서 `/mcp`만 전달하고 `/healthz`와 다른 경로는 404로 유지합니다. 설정 검사 `nginx -t` 후 운영 절차에 따라 반영합니다. 예시의 본문 한도는 8 MiB이며 `proxy_read_timeout`은 150초입니다. 클라이언트 IP별 초당 10건, 순간 초과 허용량 20건으로 제한하며 한도 초과 시 429를 반환합니다. Nginx 컨테이너의 `127.0.0.1`은 Nginx 자신입니다.

Open WebUI도 HTTPS URL로 등록하는 경우에만 컨테이너에 실제 내부 CA 파일을 읽기 전용으로 마운트하고 사용하는 Open WebUI 버전의 `AIOHTTP_CLIENT_SESSION_TOOL_SERVER_SSL` 또는 `AIOHTTP_CLIENT_SSL_CERT_FILE`을 설정합니다. 예시 경로가 아닌 실제 컨테이너 내부 경로를 사용합니다. 올바른 CA·hostname은 성공하고 잘못된 CA·hostname은 실패하는지 확인합니다. TLS 검증이나 전역 SSRF 보호를 끄지 않습니다. [공식 SSL 환경변수](https://docs.openwebui.com/reference/env-configuration/)

### 3.3 PC 클라이언트 토큰

기본 패치는 `$HOME/koda-mcp/pc-tokens/pc-client.txt`에 PC 토큰을 생성하거나 같은 토큰을 재사용합니다. 사용자·용도별 발급에는 `--pc-token-id pc-user01`처럼 고유한 ID를 지정합니다. 원본은 승인된 경로로 전달하세요. 토큰 ID가 감사 로그에 남고 `enabled: false`로 개별 폐기할 수 있습니다.

아래는 패치를 쓰지 않고 별도 PC 토큰을 수동 등록하는 절차입니다. 토큰 생성 예시는 Python 3이 있는 신뢰된 관리 환경에서 실행하고 기존 파일을 덮어쓰지 마세요.

1. 관리자만 접근하는 디렉터리에서 원본 토큰과 SHA-256 해시를 만듭니다. 원본은 승인된 비밀정보 전달 경로로만 넘깁니다.

   ```bash
   (
     umask 077
     set -o noclobber
     python3 -c 'import secrets; print(secrets.token_urlsafe(48))' > pc-token &&
       printf %s "$(cat pc-token)" | sha256sum
   )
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

클라이언트가 Origin을 보내지 않으면 Origin 검사를 생략합니다. Origin을 보낼 경우 `allowed_origins`에 등록된 정확한 HTTPS Origin과 다르면 403입니다.

### 3.4 Open WebUI 사용자 인증

Open WebUI 채팅에서 사용자별로 호출을 기록하거나 본인 첨부 파일을 검사하려면 이 설정이 필요합니다. KODA의 `openwebui_api_keys`가 로그인 세션과 개인 API 키를 모두 처리합니다. 주소를 잘못 지정하면 사용자 인증 정보가 잘못된 서버로 전달될 수 있습니다. 관리자가 신뢰하는 Open WebUI 서버의 주소만 사용하세요.

| 용도 | 예시 | 설정 위치 |
| --- | --- | --- |
| 브라우저에서 Open WebUI 접속 | `https://chat.internal.example` | `install.sh --origin`, 서버 JSON의 `allowed_origins` |
| Open WebUI 서버가 KODA 호출 | `http://koda-mcp:8766/mcp` | Open WebUI의 MCP 연결 URL |
| KODA가 사용자 확인·첨부 다운로드 | `http://open-webui:8080` | `openwebui_api_keys.url` 또는 `patch.sh --openwebui-url` |

**같은 호스트에서 프록시 없이 연결**할 때는 설치 후 `current/config/koda_mcp.json`의 기존 최상위 객체에 다음 키를 추가합니다. 기존 `public_host`, `allowed_origins`, `tokens`를 유지하세요. 아래는 추가할 부분만 보여 줍니다.

```json
{
  "openwebui_api_keys": {
    "url": "http://open-webui:8080",
    "allowed_roles": ["admin", "user"]
  }
}
```

KODA 내부 네트워크에서 실제로 확인되는 호스트명과 포트를 사용합니다. 주소에는 경로·쿼리·사용자 정보를 넣지 마세요. 기존 파일의 UID/GID `10001:10001`과 권한 `0400`을 유지하고 KODA 컨테이너를 재시작합니다. `./doctor.sh`로 기본 인증이 유지되는지 확인한 뒤 [4절](#4-open-webui-연결)의 `Session` 연결과 본인 소유 ZIP 검사를 따로 확인합니다.

**HTTPS 프록시도 설치**한다면 [3.2절의 패치 예제](#32-https-프록시로-pc-연결)처럼 `patch.sh`에 `--openwebui-url http://open-webui:8080`을 지정합니다. 이 옵션은 `install.sh`에서 지원하지 않습니다. 패치는 내부 네트워크에서 Open WebUI의 `/api/config`를 확인하고 설정을 저장합니다. `--openwebui-roles`의 기본값은 `admin,user`입니다. `user`로 한정하면 관리자 계정의 세션·개인 키도 거부됩니다. 이 검사는 토큰을 받은 후 이루어지므로 Open WebUI의 연결 접근 권한도 필요한 사용자로 제한하세요.

- Open WebUI의 `Session`은 호출자의 로그인 토큰을 KODA로 전달합니다. PC에서 개인 `sk-` 키를 이용하려면 Open WebUI에서 API 키 사용과 해당 사용자의 권한을 확인합니다. 개인 키를 여러 사람이 쓰는 연결에 등록하지 마세요.
- 등록된 KODA 토큰과 일치하지 않는 세션·개인 키는 Open WebUI의 `/api/v1/auths/`에서 확인합니다. 403 응답이면 `/api/v1/users/user/status`로 다시 확인합니다. 설치 버전의 API 키 경로 제한과 사용자 상태 설정을 점검하세요. 성공한 인증 결과는 최대 60초, 거부 결과는 최대 10초 동안 캐시됩니다. 감사 로그에는 `openwebui:<사용자 ID>`가 남습니다.
- PC 사용자들이 개인 키로 전환한 뒤 기존 PC 토큰 한 개를 제거하려면 같은 패치 명령에 `--openwebui-url`, `--remove-pc-token`과 해당 `--pc-token-id`를 지정합니다. ID 기본값은 `pc-client`입니다. 이후 패치에서 제거 옵션을 빼면 PC 토큰이 다시 생성될 수 있습니다. 서비스 토큰은 유지되며 프록시 검증도 이 토큰으로 진행됩니다.

## 4. Open WebUI 연결

설치기는 관리자 DB에 연결을 자동 등록하지 않습니다. 관리자 **Settings → Integrations → Tools → Connectors → + → MCP**에서 추가합니다. 버전에 따라 **External Tool Servers** 등으로 표시될 수 있습니다. [Open WebUI 공식 MCP 안내](https://docs.openwebui.com/features/tools/mcp/)

| 항목 | 입력 |
| --- | --- |
| 이름과 Connection ID | 예를 들어 `KODA Security`와 `koda`. KODA 토큰 ID와 별개 |
| Type | MCP (Streamable HTTP) |
| Server URL | 직접 연결 `http://koda-mcp:8766/mcp` 또는 운영 HTTPS URL |
| Auth | 기본 설치는 `Bearer`. [사용자 인증 설정](#34-open-webui-사용자-인증)을 완료했다면 `Session` |
| Key / Token | `Bearer`에는 KODA 전용 원본 토큰만 입력합니다. `Bearer ` 접두어·해시를 제외합니다. `Session`은 비워 둡니다. |
| Function Name Filter List | 전체 도구를 사용하려면 비워 둡니다. 필요한 도구로 제한할 때는 아래 이름 중에서 선택합니다. |
| Access | 실제 사용할 사용자·그룹에만 권한 부여 |

```text
koda_preflight,koda_get_security_guidance,koda_scan_changed_files,koda_compare_changed_files,koda_generate_security_report,koda_scan_uploaded_archive
```

**Verify Connection → Save**를 누른 뒤 새 채팅의 **+ → Tools**에서 KODA를 켭니다. 전체 허용이면 서버가 제공하는 여섯 도구를 확인할 수 있습니다. 모델에 전달될 때는 연결 ID가 접두어로 붙거나 긴 이름이 축약될 수 있습니다. 필터에는 서버가 제공한 원래 이름을 사용합니다. 도구 목록이 보여도 실제 모델이 호출하지 않으면 모델의 도구 호출 지원, 채팅에서의 활성화 여부, 사용자 권한을 확인합니다. [공식 도구 안내](https://docs.openwebui.com/features/tools/)

### 4.1 검사 전 확인·실제 검사·보고서 확인

`koda_preflight`에 파일의 상대 경로와 선택적인 `size_bytes`만 보냅니다. 예를 들어 `{"files":[{"path":"service/package.json"}]}`을 보내면 같은 폴더의 잠금 파일을 참고용으로 추가할지 안내합니다. `ready`는 제출 메타데이터가 입력 조건에 맞는다는 뜻입니다. 실제 검사 대상·참고 파일의 전체 텍스트는 다음 요청에서 보냅니다.

파일 첨부가 RAG 발췌문으로 바뀌면 전체 파일 검사가 아닙니다. 먼저 작은 샘플의 **경로와 전체 내용**을 직접 전달합니다. HTTP 서버는 사용자 PC·GitLab 경로를 직접 열지 않습니다. Open WebUI에 올린 ZIP은 [첨부 전용 도구](#44-채팅에-첨부한-압축-파일-검사)로 확인합니다.

```text
KODA의 koda_scan_changed_files를 실제 호출해 아래 전체 파일을 점검해줘.
standard는 sw-dev-security-49로 하고 실제 호출 결과와 미검사 범위를 보여줘.
경로: app.py
내용:
from flask import Flask
app = Flask(__name__)
app.run(debug=True)
```

위 코드는 검사할 문자열이며 실행하지 않습니다. 호출 인수의 `files`에 전체 내용이 들어갔는지, 응답에 `execution_status=completed`, `received_file_count=1`과 `config.debug-enabled`가 있는지 확인합니다. `coverage_gaps`, `unevaluated_files`, `findings_truncated`도 함께 봅니다. 상세 응답에는 설정을 관찰한 위치가 표시됩니다. 이 근거는 실제 런타임 동작이나 함수 간 흐름을 확인한 것이 아닙니다. 마지막 줄을 `app.run(debug=False)`로 바꾼 전후 전체 파일을 제출해 `koda_compare_changed_files`를 호출하고, `koda_generate_security_report`의 Markdown·HTML 응답도 확인합니다. [입력·응답 예제](../README.ko.md#수정-전후-비교점검-보고서-api)

`detail=summary`는 발견사항·본문을 의도적으로 생략한 요약이며 0건이 아닙니다. 단일 검사 요약은 `next_action`으로 다음 조치를 안내합니다. 보고서 본문이 필요하면 `detail=report`로 비교 요약과 본문을 받습니다. 비교는 `new`, `persistent`, `moved`, `not_detected`, `needs_review`, `incomparable`을 구분하며 미탐지는 해결 증명이 아닙니다. 실패·미검사·잘림을 해결로 처리하지 않습니다.

`format=html`, `report_status=ready`이면 `report`를 `report.html`에, `report_detail`을 `report-detail.html`에 UTF-8로 저장합니다. 두 파일을 같은 폴더에 놓고 `report.html`부터 열면 양방향 링크를 사용할 수 있습니다. Markdown은 기존처럼 `report` 한 개입니다. `omitted`는 요약 요청으로 렌더링을 건너뛴 경우, `too_large`는 응답 한도로 본문을 제공하지 못한 경우입니다. 후자는 검사 범위를 줄여 재요청합니다.

### 4.2 결과 카드와 대체 표시

단일 검사·비교·보고서는 외부 자원 없이 표시할 수 있는 `ui://koda/results.html` 리소스를 제공합니다. MCP Apps를 지원하는 호스트는 구조화 결과를 카드로 표시할 수 있습니다. 파일 저장은 호스트가 지원할 때만 사용할 수 있습니다. 설치 대상의 Open WebUI와 브라우저에서 표시·저장 가능 여부를 따로 확인합니다. 카드가 없으면 기존 구조화 결과와 텍스트를 사용하고, 보고서 본문은 위 파일명으로 직접 저장합니다.

### 4.3 시간 제한

단일 검사는 최대 60초입니다. 비교·보고서는 양쪽 입력 선검증 후 한 슬롯에서 두 검사를 순차 실행하며 대기 포함 전체 검사 예산은 기본·최대 120초입니다. 정리·보고서 렌더링·모델 답변에는 별도 시간이 들 수 있습니다. 비교 대기는 기본 2초·최대 10초, 대기 요청 최대 4건이며 자리를 얻지 못하면 `busy`입니다. 단일 검사도 최대 2초 기다린 뒤 `busy`입니다. 설치기는 Docker CPU가 2개 이상이면 검사 2건을 동시에 실행합니다(CPU 2개, `runtime.env`의 `KODA_MCP_CPUS=2`). CPU가 1개면 1건입니다.

Open WebUI의 `MCP_INITIALIZE_TIMEOUT`은 초기 연결·도구 목록·리소스 조회 등에 쓰이고 `AIOHTTP_CLIENT_TIMEOUT_TOOL_SERVER`는 실제 도구 실행 응답용입니다. 비교·보고서 사용 시 실제 실행 시간을 고려해 후자와 프록시 제한을 조정합니다. 예를 들어 실행 응답 180초·프록시 150초를 적용할 수 있으며 설치 버전 지원 여부와 현재 값을 확인합니다. 초기화 시간만 늘려 장시간 검사 문제를 해결하려 하지 않습니다. [공식 timeout 환경변수](https://docs.openwebui.com/reference/env-configuration/)

### 4.4 채팅에 첨부한 압축 파일 검사

`koda_scan_uploaded_archive`는 본인이 Open WebUI에 올린 `.zip`, `.tar.gz`, `.tgz`, `.tar` 파일을 가져옵니다. 지원하는 단일 텍스트 파일도 `file_id`로 지정해 검사할 수 있습니다(`archive.format=single_file`). KODA에 등록한 공용 토큰은 첨부 파일을 읽을 수 없습니다. 도구 목록에 이 기능이 표시되어도 공용 토큰으로 호출하면 `user_credential_required`입니다.

1. [사용자 인증](#34-open-webui-사용자-인증)을 구성한 뒤 Open WebUI 연결의 Auth를 `Session`으로 지정합니다. 업로드 최대 크기·허용 확장자와 압축 파일의 텍스트 추출 처리 여부를 확인합니다.
2. 도구 호출을 지원하는 모델에서 Native 모드와 Builtin Tools를 켭니다. [공식 MCP 문서](https://docs.openwebui.com/features/tools/mcp/)에 따르면 이 구성에서 모델은 `<attached_files>`의 파일 ID를 볼 수 있습니다. 첨부 파일 자체가 MCP 인수에 자동으로 들어가지는 않습니다.
3. 본인 계정으로 위 `app.py` 하나를 담은 ZIP을 올리고 “방금 첨부한 ZIP의 파일 ID를 사용해 KODA의 koda_scan_uploaded_archive를 호출해 줘”라고 요청합니다. 응답의 `archive.file_id`, `archive.name`과 `files_scanned=1`을 확인합니다.

KODA는 호출자의 자격으로 Open WebUI API에서 소유자를 확인한 뒤 `/api/v1/files/{id}/content`로 파일을 받습니다. 관리자도 다른 사용자 소유 파일은 검사할 수 없습니다. `file_id`가 없으면 `file_name`으로 검색합니다. 둘 다 생략하면 위 네 압축 확장자로 검색합니다. 검색 결과 중 본인이 가장 최근에 올린 파일을 선택하므로 다른 채팅의 파일일 수 있습니다. 원하는 파일을 지정할 때는 ID를 권장합니다. `path_prefix`는 검사 범위를 지정한 폴더로 좁힙니다.

| 한도 | 동작 |
| --- | --- |
| 압축 파일 기본 64 MiB | 컨테이너 환경변수 `KODA_MCP_MAX_ARCHIVE_MB`로 1–128 MiB 지정 가능. 번들 Compose는 기본값 사용 |
| 파일당 512 KiB | 링크, 위험 경로, 빌드·의존성 폴더, 지원하지 않는 파일 등은 건너뜁니다. 사유는 `files_skipped`에서 확인합니다. |
| 최대 항목 10만 개, 검사 파일 2만 개 | 압축 해제 합계 1 GiB, ZIP 중앙 디렉터리 32 MiB 제한. 별도 리더 프로세스에서 메모리로 해제합니다. |
| 기본 120초, 최대 140초 | 서버 전체에서 압축 검사 1건을 실행합니다. 최대 50개씩 일반 검사 슬롯을 사용합니다. |
| 상세 목록 기본 50건, 최대 200건 | `findings_total`, `findings_truncated`와 `findings_total_is_lower_bound`를 같이 확인합니다. |

입력이나 압축 구조가 허용 범위를 벗어나면 검사 시작 전에 거부될 수 있습니다. 일부만 검사했다면 `execution_status=partial`과 `coverage_gaps`를 확인합니다. 원문 전체를 모델의 도구 인수에 넣을 필요가 없지만 Open WebUI의 첨부 처리와 모델에 전달되는 결과는 별도로 관리해야 합니다.

**확인 범위** — 별도 내부 Docker 네트워크에서 KODA 0.4.0과 Open WebUI 0.14.3 slim을 연결해 Session 연결 검증, 도구 여섯 개 조회, 결과 카드 리소스 읽기, 본인 ZIP의 ID 지정 및 최근 파일 검사를 확인했습니다. 실사용 모델의 자동 호출, 브라우저 카드 표시·파일 저장과 조직의 실제 폐쇄망 환경은 설치 대상에서 확인하세요.

## 5. 진단과 과거 오류 대응

설치가 한 번 이상 성공했다면 번들 루트에서 실행합니다. 최초 설치가 실패했다면 `current`가 없으므로 먼저 설치 오류와 해당 릴리스 경로를 확인하세요. 진단기는 서비스 재시작이나 토큰 변경 없이 기존 서비스 토큰으로 예제 도구를 호출합니다. Open WebUI가 연결된 경우 컨테이너에서 KODA로 접근해 인증 없는 요청이 401을 받는지도 확인합니다. 사용자별 첨부 권한과 PC 프록시 경로는 별도로 확인하세요.

```bash
./doctor.sh --install-dir "$HOME/koda-mcp"
```

| 증상 | 원인 확인·조치 |
| --- | --- |
| 이름 해석 실패/연결 거부 | Open WebUI 기준 공유 내부 네트워크·KODA health·URL 확인. 컨테이너 안 `localhost` 오사용 확인 |
| 인증 없는 `/mcp`가 401 | 네트워크·Host를 통과한 정상 인증 거부. 인증 성공/실제 도구 호출과 구분 |
| 421 | URL의 Host·포트를 `public_host`와 정확히 일치 |
| 인증한 요청이 401 | 서비스 토큰 해시·enabled 또는 사용자 세션·역할·개인 키 권한 확인. Bearer 입력란에 접두어·ID를 넣지 않음 |
| 503 / `identity_provider_unavailable` | KODA에서 Open WebUI로 가는 내부 URL·DNS·TLS·응답·인증 확인 부하 점검 |
| `user_credential_required` | 서비스 토큰으로는 첨부를 읽을 수 없음. `openwebui_api_keys`와 `Session` 연결 확인 |
| `archive_not_found` | 실제 업로더·파일 ID·Open WebUI 파일 접근 권한 확인 |
| 429 | 프록시의 클라이언트별 요청 제한 확인 |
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
| `nginx: command not found` | 직접 Docker 연결은 Nginx 불필요. `patch.sh`는 번들의 Nginx 컨테이너를 사용하며 호스트에 직접 설치할 때만 별도 패키지 필요 |
| `^[[200~sudo` 오류 | 붙여넣기 제어문자 혼입. Ctrl+C 뒤 명령을 다시 입력 |
| 목록/호출 실패 | MCP 타입·접근 권한·인증과 도구 서버 활성화 확인. 필터를 비우거나 도구 원래 이름을 명시 |
| 모델이 호출하지 않음 | 새 채팅 도구 활성화·모델 tool calling·실제 인자 확인 |
| 재생성 후 연결 소실 | 생성된 `openwebui-compose.sh` 실행기로 원본 Compose와 override를 함께 적용했는지 확인 |
| busy/timed_out/failed | 입력 한도·검사별 시간·클라이언트/프록시 제한 확인. 완료로 보고하지 않음 |

직접 상태를 확인할 때는 Compose 라벨로 KODA 컨테이너를 찾습니다. 설치 시 `--project`를 바꿨다면 아래 `PROJECT`에도 같은 값을 지정하세요.

```bash
PROJECT=koda-mcp
KODA_CONTAINER="$(docker ps -aq \
  --filter "label=com.docker.compose.project=$PROJECT" \
  --filter 'label=com.docker.compose.service=koda-mcp')"
if [[ "$KODA_CONTAINER" =~ ^[0-9a-f]+$ ]]; then
  docker inspect --format '{{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} restart={{.RestartCount}}' "$KODA_CONTAINER"
  docker exec "$KODA_CONTAINER" python -c 'from urllib.request import urlopen; print(urlopen("http://127.0.0.1:8766/healthz", timeout=2).read().decode())'
  docker logs --tail=100 "$KODA_CONTAINER"
else
  echo '컨테이너가 없거나 여러 개입니다. 프로젝트명을 확인하세요.' >&2
fi
```

JSON 전체·토큰·검사 소스 대신 실패 메시지와 파일 권한·컨테이너 상태만 기록합니다. `/healthz`는 내부 확인용이며 프록시의 404는 정상입니다. Open WebUI의 오프라인 모드는 네트워크 격리 장치가 아니므로 실제 폐쇄망 경계는 Docker·호스트·조직망 정책으로 유지합니다.

## 6. 업그레이드와 자동 정리

업그레이드도 새 반입 디렉터리에서 외부 해시를 검증하고 같은 설치 루트·**기존 Compose 프로젝트명**으로 `install.sh`를 실행합니다. 기존 설정·토큰을 재사용하고 자동으로 토큰을 회전하지 않습니다. 복구가 필요한 환경에서는 업그레이드 전에 이전 원본 번들과 체크섬, 운영 설정, 원본 토큰과 인증서를 조직의 보호 절차에 따라 보관합니다. 해시에서 토큰 원본을 복원할 수 없습니다.

정리는 KODA health, 인증된 여섯 MCP 도구 호출(압축 도구는 공용 토큰 거부 확인), Open WebUI 연결 검사(연결 옵션 사용 시), 새 릴리스 활성화가 모두 성공한 뒤 실행합니다. 그전까지 기존 실행 이미지와 설정을 유지합니다. 기동 단계 이후 실패하면 설치기는 이전 KODA 배포 복구를 시도하며 이전 배포가 없으면 KODA를 중지합니다. 상태와 로그를 확인하세요. 설치 검증 실패 시 용량 정리는 시작하지 않습니다. Open WebUI에서 이미 수행한 재생성·변경은 별도로 점검합니다.

`patch.sh`에서는 첫 단계인 `install.sh`가 먼저 활성화와 정리를 마칩니다. 이후 PC 인증·HTTPS 프록시 설정이나 검증이 실패해도 이미 완료한 KODA 설치가 자동으로 취소되지 않습니다. KODA와 프록시 상태를 각각 확인하세요.

성공 후 자동 정리 범위는 다음과 같습니다.

- 같은 KODA 이미지 저장소의 구 이미지·태그와 기존 배포에서 확인한 이미지 중 사용하지 않는 항목.
- 설치 루트의 관리되는 이전 릴리스와 설치 중에만 사용한 임시 복구 파일.
- 현재 설정·토큰·실행 이미지·진단기와 Open WebUI 실행기는 계속 사용합니다.

실행 중이거나 정지된 다른 컨테이너가 참조하는 이미지·설치 파일은 보호합니다. 이미지 삭제는 강제 옵션 없이 수행하며 전역 `prune`, 빌드 캐시·볼륨·다른 서비스 삭제는 수행하지 않습니다. 삭제·보호·실패 결과는 설치 루트의 `cleanup-result.json`에서 확인합니다. 정리 일부가 실패해도 검증을 통과한 새 서비스는 유지됩니다.

Docker 이미지는 레이어를 공유하므로 삭제한 이미지의 표시 크기를 그대로 회수 용량으로 계산하지 않습니다. 정리 로그의 파일 크기와 `docker system df` 결과를 확인합니다. 성공 후에는 이전 버전으로 되돌릴 파일이 남지 않을 수 있습니다. 재설치할 때는 원본 반입 번들을 사용합니다. 반입 압축파일·추출본은 설치 루트와 별도로 관리하므로 반입 매체의 정리 절차에 따라 삭제할 수 있습니다.

## 7. 응답 해석과 운영 기록

기본 기준은 `sw-dev-security-49`이며 `all`은 명시 요청할 때만 씁니다. line-level finding마다 줄·마스킹 문제 코드·기준·사유·권고조치를 보존합니다. `direct_control`과 `related_category` 매핑은 설명 근거이며 형식적 위반/준수 판정이 아닙니다.

텍스트 도구의 검사 대상·참고 파일은 버전당 합계 최대 20개, 파일당 UTF-8 512 KiB, 단일 요청 내용 합계 5 MiB입니다. 비교·보고서는 양쪽 내용 합계 5 MiB입니다. 참고 파일은 문맥에만 쓰이며 자체 검사는 하지 않습니다. 파일명 변경은 명시적 `path_mappings`로 제공하고 반복 코드 대응이 모호하면 `needs_review`를 보존합니다. 한 줄이 2,000바이트를 넘으면 해당 파일은 검사 제외되며 결과 최대 200건·잘림 상태를 확인합니다.

`completed`는 실행 완료이며 안전·준수 보장이 아닙니다. `partial`은 검사 가능한 범위만 수행한 결과입니다. `unevaluated_files[].scope`는 검사 종류별 제외를 나타내며 비교도 검사 종류별로 가능한 결과를 보존합니다. `coverage_gaps`, `findings_truncated`, 실패·timeout·busy를 보고서에 유지합니다. 서버는 요청별 임시 파일을 정리합니다. 원격 저장소나 이전 검사 결과를 조회하지 않습니다. 보고서 본문은 응답 문자열이며 서버 파일 저장소가 아닙니다.

단계·파일별 시간과 워커 최대 RSS는 `performance`/`performance_ms`로 확인합니다. LLM 도구 선택·답변 생성 시간과 구분합니다. KODA의 요청 감사 로그는 원본 코드와 파일 경로를 기록하지 않습니다. 첨부 검사에서는 업로드 파일 ID, SHA-256, 크기와 검사 파일 수가 기록될 수 있습니다. 사용자·토큰 ID를 포함하는 로그의 접근 권한과 보관 기간을 관리하세요.

설치 완료 기록에는 압축본 해시, 이미지 ID, 프로젝트명, health·진단 결과, Open WebUI 영구 연결 상태, 여섯 도구 목록, 실제 도구 호출 결과를 남깁니다. 내부 CA·Open WebUI 결과 카드·브라우저 파일 저장·실제 모델 호출은 배포 대상에서 직접 확인한 결과만 기록합니다. 확인하지 못한 항목은 `UNVERIFIED`로 남깁니다.

## 8. 연결망에서 새 반입본 생성

공개된 [v0.4.0 번들](https://github.com/jhny-kor/KODA-MCP/releases/tag/v0.4.0)을 사용하면 이 단계는 생략합니다. 자체 빌드가 필요한 경우 신뢰하는 Git 체크아웃의 저장소 루트에서 진행하세요. GitHub의 소스 ZIP에는 빌드에 필요한 Git 커밋 정보가 없습니다.

- 연결망 빌드 PC에는 Git, Python과 pip, Docker Engine·Compose v2, `docker save --platform` 지원과 CycloneDX를 출력하는 `syft` 또는 `docker sbom`이 필요합니다. 아래 예시는 Python 3.12를 기준으로 합니다. ARM 빌드 PC는 Linux amd64 이미지 실행 환경도 필요합니다.
- `deploy/Dockerfile`의 고정 베이스 이미지와 Linux amd64용 Nginx를 미리 준비합니다. 아래 예시는 공개 0.4.0 번들의 메타데이터에 기록된 Nginx 원본 다이제스트를 사용합니다. 다른 승인 이미지를 쓰려면 `KODA_PROXY_SOURCE_IMAGE`로 로컬 이미지 참조를 지정합니다. 지정하지 않으면 `nginx:stable-alpine`을 로컬에서 찾습니다.
- 패키징은 저장소의 `src`, `scripts`, `tests`, `docs`, `deploy` 파일을 복사합니다. 운영 비밀값이 없는 깨끗한 체크아웃과 전용 wheel 디렉터리를 사용합니다. 기존 압축본·체크섬은 덮어쓰지 않습니다.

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

KODA 이미지 빌드의 RUN 단계는 `--network=none`으로 실행합니다. 전체 검증에서는 두 이미지의 파일·아키텍처, 소스·wheel 해시와 SBOM, KODA의 UID·Compose·실행 상태, 임시 내부 네트워크에서의 외부 TCP·DNS 차단, 인증과 도구 호출을 확인합니다. 별도 Nginx 서비스와 실제 Open WebUI를 기동하는 검사는 포함하지 않습니다.

결과 파일 `dist/koda-mcp-security-0.4.0-linux-amd64.tar.gz.verification.json`에서 `archive_verified`와 `runtime_verified`를 모두 확인하세요. `--archive-only`는 파일 확인만 수행하며 실행 검증을 대신하지 않습니다. 직접 만든 번들의 SHA-256은 공개본과 다를 수 있습니다. 해당 빌드의 승인 해시와 체크섬을 사용합니다.
