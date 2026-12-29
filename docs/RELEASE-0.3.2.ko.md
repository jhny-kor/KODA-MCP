# KODA MCP 0.3.2 릴리스 안내

> 0.3.2에서 추가한 Open WebUI API 키 인증과 당시 확인한 설정에 관한 기록입니다. 현재 배포의 인증 방식과 업그레이드 절차는 [폐쇄망 운영 안내](../deploy/README-airgap.ko.md)를 참고하세요.

0.3.2는 PC 사용자가 **자기 Open WebUI API 키(`sk-…`)로 KODA를 호출**할 수 있게 합니다. 서버 관리자가 사용자마다 PC 토큰을 따로 발급해 전달할 필요가 없습니다. 검사 엔진·도구·응답 형식과 0.3.1의 HTTPS 프록시 구성은 그대로입니다.

## 동작

1. PC가 `Authorization: Bearer sk-…`로 `https://<FQDN>:<포트>/mcp`를 호출합니다.
2. KODA는 등록된 서비스·PC 토큰과 먼저 비교합니다. 일치하지 않고 `sk-`로 시작하면 같은 Docker 네트워크의 Open WebUI에 그 키의 주인을 묻습니다.
   - `GET /api/v1/auths/`를 먼저 부릅니다. Open WebUI 0.12 이상은 API 키에 403을 주므로 `GET /api/v1/users/user/status`로 다시 묻습니다.
3. Open WebUI가 사용자를 돌려주고 그 역할이 허용 목록(기본 `admin`, `user`)에 있으면 통과합니다. `pending` 사용자, 삭제·재발급된 키, Open WebUI가 거절한 키는 401입니다.
4. 감사 로그 `token_id`에 `openwebui:<Open WebUI 사용자 ID>`가 남습니다. 키 원문은 로그·응답에 남지 않습니다.

- 결과는 프로세스 메모리에 잠시 보관합니다. 통과 60초, 거절 10초입니다. 키를 삭제하거나 사용자를 강등하면 최대 60초 뒤부터 거절됩니다.
- Open WebUI가 응답하지 않거나 예상과 다른 응답을 주면 503 `identity_provider_unavailable`로 거절합니다(fail closed). 리다이렉트는 따라가지 않습니다. 확인 대기가 32건을 넘으면 새 키는 바로 503을 받으므로, 무작위 키를 쏟아부어도 Open WebUI 호출이 쌓이지 않습니다.
- 기존 Open WebUI 서비스 토큰과 PC 토큰은 그대로 동작합니다.

## Open WebUI 쪽 준비

- **관리자 설정 > 일반 > API 키 사용**을 켭니다(`ENABLE_API_KEYS`, 0.6.36 이하는 `ENABLE_API_KEY`).
- 0.6.37 이상에서 관리자가 아닌 사용자는 **권한 > 기능 > API 키**가 있어야 키를 만들고 쓸 수 있습니다. 기본 권한이나 그룹 권한에서 켭니다.
- 0.12 이상은 **사용자 상태(User Status)** 기능이 켜져 있어야 합니다(`ENABLE_USER_STATUS`, 기본 켜짐). 꺼져 있으면 모든 키가 401입니다.
- API 키 엔드포인트 제한을 켰다면 허용 목록에 `/api/v1/auths/`와 `/api/v1/users/user/status`를 넣습니다.
- 각 사용자는 **설정 > 계정 > API 키**에서 키를 만듭니다.

## 실행

0.3.1 패치에 쓴 옵션에 `--openwebui-url`을 더합니다. 아래 예시의 도메인, 인증서·키 경로, 컨테이너명과 내부 주소는 운영 환경에 맞게 바꿉니다. URL은 KODA 네트워크에서 접근할 수 있는 Open WebUI 주소입니다.

```bash
./patch.sh --fqdn koda-mcp.corp.example --tls-cert /secure/koda-mcp.crt --tls-key /secure/koda-mcp.key \
  --openwebui-container open-webui --openwebui-url http://open-webui:8080 \
  2>&1 | tee ~/koda-mcp/patch.log
```

- 패치는 설정에 `openwebui_api_keys`를 넣고 KODA를 재시작합니다.
- 허용 역할은 기본 `admin,user`입니다. 관리자 키는 Open WebUI 관리자 권한 전체이므로, 관리자 키를 KODA로 보내지 않게 하려면 `--openwebui-roles user`를 붙입니다.
- 패치는 Open WebUI의 공개 `/api/config`를 읽어 URL을 확인하고 버전을 출력합니다.
- 설정은 이후 업그레이드에서도 그대로 이어집니다. 끄려면 운영 설정에서 `openwebui_api_keys` 항목을 지우고 KODA를 재시작합니다.

## 제한

- API 키는 Open WebUI 전체 권한을 가진 비밀값입니다. KODA는 설정한 URL로만 보내고 저장하지 않지만, PC 설정 파일에 보관되므로 사용자에게 관리 책임을 안내합니다.
- Open WebUI 컨테이너가 다시 만들어져 KODA 네트워크에서 빠지면 Open WebUI 연결과 API 키 확인이 함께 멈춥니다. `docker network connect <KODA 내부 네트워크> open-webui`로 다시 붙입니다.
