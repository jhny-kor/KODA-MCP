# KODA MCP 0.3.3 릴리스 안내

> 0.3.3에서 도입한 세션 인증과 PC 토큰 관리에 관한 기록입니다. 현재 배포의 인증 방식과 업그레이드 절차는 [폐쇄망 운영 안내](../deploy/README-airgap.ko.md)를 참고하세요.

0.3.3은 0.3.2의 검사 엔진·도구·응답 형식을 유지하면서 인증과 HTTPS 프록시에 세 가지 변경을 적용했습니다.

1. **Open WebUI 채팅의 도구 호출도 사용자별로 인증합니다.** Open WebUI의 KODA 연결 Auth를 **Session**으로 바꾸면 Open WebUI가 로그인한 사용자의 세션 토큰(JWT)을 보냅니다. KODA는 이 토큰도 `sk-` 키와 같은 방법으로 Open WebUI에 확인합니다. 감사 로그에는 공용 서비스 토큰 대신 `openwebui:<사용자 ID>`가 남습니다.
2. **공용 PC 토큰을 지울 수 있습니다.** `patch.sh --remove-pc-token`은 0.3.1에서 만든 PC 토큰을 설정과 파일에서 지웁니다. 이후 PC 사용자는 각자의 Open WebUI API 키로 접속합니다.
3. **HTTPS 프록시에 클라이언트별 요청 제한을 둡니다.** IP마다 초당 10건(순간 20건)을 넘으면 429입니다. 임의의 키나 세션을 쏟아부어 Open WebUI 확인을 밀어내는 것을 막습니다.

## 세션 인증 동작

- `--openwebui-url`(0.3.2)을 설정했다면 따로 켤 것은 없습니다. 같은 설정이 `sk-` 키와 세션 토큰을 함께 받습니다.
- 세션 토큰은 `GET /api/v1/auths/`가 바로 답하므로 Open WebUI 0.12에서도 추가 설정이 필요 없습니다.
- 만료된 세션은 401입니다. 로그아웃한 세션을 바로 막으려면 Open WebUI가 Redis를 써야 합니다(Redis가 없으면 만료 때까지 유효). 통과 결과는 60초 캐시되므로 그동안은 계속 통과합니다. fail closed·대기 제한은 0.3.2와 같습니다.
- 허용 역할도 똑같이 적용됩니다. `--openwebui-roles user`로 제한했다면 **관리자 계정은 Open WebUI 채팅에서도 KODA 도구를 쓸 수 없습니다.**
- Session 방식에서는 도구를 호출할 때마다 사용자의 Open WebUI 로그인 토큰이 KODA로 갑니다. 관리자 토큰은 Open WebUI 관리자 권한 전체입니다. KODA는 저장하지 않지만, 관리자 토큰이 KODA를 거치지 않게 하려면 `--openwebui-roles user`를 쓰고 관리자는 일반 계정으로 도구를 쓰게 합니다.

### Open WebUI 설정 바꾸기

1. 관리자 설정에서 KODA 도구 연결을 엽니다.
2. **Auth**를 `Bearer`에서 `Session`으로 바꾸고 저장합니다. URL(`http://koda-mcp:8766/mcp`)은 그대로 둡니다.
3. 새 채팅에서 도구를 호출하고 KODA 감사 로그에 `openwebui:<사용자 ID>`가 남는지 확인합니다.

문제가 생기면 Auth를 다시 `Bearer`로 돌리면 됩니다. 서비스 토큰(`client-token.txt`)은 지우지 않으므로 바로 원래대로 동작합니다.

## PC 토큰 제거

`sk-` 키로 PC 접속이 되는 것을 확인한 뒤, 평소 패치 명령에 `--remove-pc-token`을 더합니다. `--openwebui-url`을 함께 지정해야 합니다. 아래 예시의 도메인, 인증서·키 경로, 컨테이너명과 내부 주소는 운영 환경에 맞게 바꿉니다.

```bash
./patch.sh --fqdn koda-mcp.corp.example --tls-cert /secure/koda-mcp.crt --tls-key /secure/koda-mcp.key \
  --openwebui-container open-webui --openwebui-url http://open-webui:8080 --remove-pc-token \
  2>&1 | tee ~/koda-mcp/patch.log
```

- Open WebUI URL 확인과 API 키 설정을 먼저 마친 뒤에 `--pc-token-id`(기본 `pc-client`) 토큰을 설정에서 지우고 `pc-tokens/<ID>.txt`를 삭제합니다. 그다음 KODA를 재시작합니다.
- 다시 실행해도 같은 결과입니다. Open WebUI 서비스 토큰은 ID가 달라도(`client-token.txt`와 같은 토큰이면) 지울 수 없습니다.
- 한 번에 ID 하나만 지웁니다. 사용자별로 PC 토큰을 여러 개 만들었다면 ID마다 실행합니다.
- 4단계 프록시 검증은 PC 토큰 대신 Open WebUI 서비스 토큰으로 TLS·Host 고정·검사를 확인합니다. `sk-` 키 접속 자체는 각 호출 때 Open WebUI가 확인하므로, 패치 후 PC 한 대에서 직접 확인합니다.
- Open WebUI 서비스 토큰은 PC 경로에서도 계속 통과합니다. 이 토큰은 Open WebUI 연결 설정과 서버의 `client-token.txt`에만 두고 PC에 나눠 주지 않습니다.
- 다시 PC 토큰이 필요하면 `--remove-pc-token` 없이 패치를 실행합니다. 새 토큰이 만들어집니다. **이후 업그레이드 때도 `--remove-pc-token`을 빼면 공용 PC 토큰이 다시 생기므로** 같은 옵션을 계속 붙입니다.
- 이전 릴리스로 롤백하면 그 릴리스 설정에 남은 옛 PC 토큰이 다시 유효해집니다. PC 설정 파일에서도 옛 토큰을 지우게 안내합니다.

## 제한

- 세션 토큰과 API 키는 Open WebUI 전체 권한을 가진 비밀값입니다. KODA는 설정한 Open WebUI URL로만 보내고 저장하지 않습니다.
- Open WebUI가 멈추거나 KODA 네트워크에서 빠지면 Session 연결의 도구 호출과 PC의 API 키 접속이 함께 503이 됩니다. Bearer 연결은 영향을 받지 않습니다.
- 실제 Open WebUI v0.12.3에서 Session 인증이 사용자 세션 토큰을 보내는 것은 소스로 확인했고, 동작 검증은 같은 응답을 흉내 낸 가짜 서버로 했습니다.
