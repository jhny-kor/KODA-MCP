# KODA MCP 0.3.1 릴리스 안내

> 0.3.1에서 도입한 HTTPS 프록시와 PC 토큰에 관한 기록입니다. 현재 배포의 인증 방식과 업그레이드 절차는 [폐쇄망 운영 안내](../deploy/README-airgap.ko.md)를 참고하세요.

0.3.1은 기존 사내 배포를 그대로 둔 채 **개발자 PC에서도 HTTPS로 KODA를 호출**할 수 있게 하는 패치입니다. 검사 엔진·도구·응답 형식은 [0.3.0](RELEASE-0.3.0.ko.md)과 같습니다.

## 바뀐 점

- **`patch.sh` 한 번 실행:** KODA 업그레이드 → PC용 토큰 발급 → HTTPS 프록시 기동 → 두 경로 검증을 순서대로 수행합니다.
- **기존 배포 유지:** 기존 KODA 컨테이너·Compose 프로젝트·설정·토큰·Docker 네트워크를 이어받습니다. Open WebUI URL `http://koda-mcp:8766/mcp`와 토큰은 바뀌지 않습니다.
- **Nginx 이미지 포함:** `image/koda-mcp-proxy-0.3.1-amd64.tar`(nginx stable-alpine, linux/amd64)를 번들에 넣었습니다. 폐쇄망에서 pull하지 않습니다. SBOM은 `metadata/SBOM-proxy.cdx.json`입니다.
- **Host 고정:** 프록시는 외부 Host를 지정한 이름으로만 받고(불일치 421) KODA에는 기존 `public_host`를 전달합니다. 그래서 KODA 설정을 바꾸지 않고 두 경로를 동시에 씁니다.
- **PC 토큰 분리:** PC 토큰은 `pc-tokens/<ID>.txt`에 따로 만들고 감사 로그에 그 ID가 남습니다. 다른 ID로 다시 실행하면 사용자별 토큰을 더 만듭니다.

## 실행

압축을 푼 0.3.1 번들 루트에서 실행합니다. 아래 도메인과 인증서·키 경로는 예시입니다. 인증서는 PC가 신뢰하는 사내 CA가 발급한 것이어야 합니다.

```bash
./patch.sh --fqdn koda-mcp.corp.example \
  --tls-cert /secure/koda-mcp.crt --tls-key /secure/koda-mcp.key
```

443이 이미 사용 중이면 `--https-port 8443`을 붙입니다. 그 밖의 옵션(`--persist-openwebui`, `--openwebui-container` 등)은 `install.sh`로 그대로 전달됩니다. 결과는 `$HOME/koda-mcp/proxy-probe-result.json`에 남습니다.

## 제한

- PC가 `--fqdn` 이름을 이 서버로 해석해야 합니다(DNS 또는 hosts).
- 프록시는 `0.0.0.0:<포트>`로 게시됩니다. 접근 범위는 방화벽 정책으로 제한합니다.
- 검증은 프록시 컨테이너까지의 TLS·토큰·Host·실제 검사 호출입니다. PC에서 방화벽을 넘어 오는 경로는 PC에서 직접 확인합니다.
