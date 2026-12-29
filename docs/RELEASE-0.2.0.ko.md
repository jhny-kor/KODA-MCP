# KODA MCP 0.2.0 릴리스 안내

> 0.2.0 폐쇄망 배포 당시의 기록입니다. 현재 설치할 버전의 파일명과 도구 목록은 [폐쇄망 빠른 설치](AIRGAP-QUICKSTART.ko.md)에서 확인하세요.

배포 대상은 Linux amd64 / Python 3.12입니다. 반입 파일은 `koda-mcp-security-0.2.0-linux-amd64.tar.gz`와 `koda-mcp-security-0.2.0-linux-amd64.tar.gz.sha256`이며 이미지 태그는 `koda-mcp-security:0.2.0`입니다. 실제 압축본 해시는 해당 번들과 함께 생성된 체크섬 파일에서 확인합니다.

## 기능

| 도구 | 입력·결과 |
| --- | --- |
| `koda_get_security_guidance` | 작업 요약 → 기준별 보안 가이드 |
| `koda_scan_changed_files` | 변경 파일 전체 내용·선택적 참고 파일 → 부분 정적 검사 |
| `koda_compare_changed_files` | 수정 전후 전체 파일 → 재검사·변경 상태 비교 |
| `koda_generate_security_report` | 수정 전후 전체 파일 → 재검사·Markdown/HTML 보고서 |

비교는 `new`, `persistent`, `moved`, `not_detected`, `needs_review`, `incomparable`을 구분합니다. 미탐지는 해결 증명이 아니며 실패·미검사·잘림은 해결로 계산하지 않습니다. 코드 검사만 미지원이어도 수행한 비밀값 등 다른 검사 종류의 결과는 비교할 수 있습니다.

- 비교 `detail=summary`: 발견사항·코드 대신 상태·건수·기준·엔진·한계·파일 해시·계측만 반환.
- 보고서 `detail=summary`: 요약만 반환하며 본문 렌더링 생략. `detail=report`: 요약과 본문. 기본 `full`: 상세 비교와 본문.
- 양쪽 입력 선검증, 단일 실행 슬롯에서 전후 순차 검사, 짧은 대기열(최대 4건), 대기 포함 최대 120초 검사 예산.
- 명시적 `path_mappings`와 주변 문맥으로 파일명 변경·반복 코드 대응 개선. 모호하면 `needs_review` 유지.
- `context_files` / `before_context_files` / `after_context_files`는 참고용으로만 사용하며 독립 검사하지 않음.
- 단계·파일·검사 종류별 시간과 워커 최대 RSS 계측.
- 보고서의 신규 고위험 우선 요약, 심각도×변경 상태 표, 목차·이동 링크·인쇄 스타일.

보고서는 입력을 새로 검사해 응답 문자열로 반환하며 서버 디스크에 저장하지 않습니다. 같은 입력을 비교 도구와 보고서 도구에 각각 보내면 각각 재검사합니다. 보고서 도구 하나로 비교와 본문을 함께 받을 수 있습니다. 현재 요청 형식은 [비교·점검 보고서 API 예제](../README.ko.md#수정-전후-비교점검-보고서-api)를 참고하세요.

## 설치와 운영

`install.sh`가 내부 체크섬·이미지·설정·권한·기동·health·MCP 호출을 순서대로 검사합니다. `--persist-openwebui`는 기존 Compose를 확인해 영구 네트워크 override를 추가하고 Open WebUI 서비스만 재생성합니다. 원본 확인이 불가능하면 수동 적용 대기 상태를 안내합니다. 이후 Open WebUI 재배포는 생성한 `openwebui-compose.sh` 실행기로 override를 함께 적용해야 합니다. 설치기는 Docker/Open WebUI/LLM을 설치하거나 관리자 MCP 연결을 자동 등록하지 않습니다.

원본 토큰은 반입물에 포함하지 않습니다. 서버 JSON은 UID/GID `10001:10001`, mode `0400`이며 digest만 저장합니다. 신규 원본 토큰은 설치 호스트의 `client-token.txt`(mode `0600`)에서 관리합니다. 기존 설정·토큰은 재사용하고 릴리스 디렉터리를 분리합니다. `doctor.sh`는 상태·연결을 다시 점검합니다.

설치·인증된 네 도구 호출·클라이언트 연결 검증이 성공하면 사용하지 않는 구 KODA 이미지와 이전 릴리스·임시 복구 파일을 자동 정리합니다. 설치에는 실행에 필요한 파일만 복사해 이미지 tar·wheelhouse·소스의 중복 보관을 없앴습니다. 현재 이미지·토큰·설정과 다른 컨테이너가 참조하는 자원은 보호합니다. 정리 결과는 `cleanup-result.json`에 기록하며, 설치 검증 실패 시 기존 이미지를 삭제하지 않습니다. 별도 백업·성공 후 롤백 보관 절차는 사용하지 않습니다.

0.2.0 설치 후에는 반입 대상에서 Open WebUI의 네 도구 목록과 실제 모델 호출, 운영 CA/FQDN을 최종 확인해야 합니다. 현재 운영 환경은 [운영·오류·복구 절차](../deploy/README-airgap.ko.md)를 참고하세요.

## 배포 전 검증

2026-10-21 Mac ARM의 Docker에서 Linux amd64 이미지를 에뮬레이션하고, Linux 볼륨으로 실제 UID/GID·파일 권한을 검증했습니다. 신규 설치, 토큰을 재사용한 재설치, 생성한 실행기를 통한 Open WebUI 클라이언트 컨테이너 재생성, 기존 배포 인계 중 의도적 실패 후 이미지·설정 경로 복구를 확인했습니다. 클라이언트는 Python 기반 연결 시험용 컨테이너이며 실제 Open WebUI UI·모델 호출 검증과 구분합니다.

전체 단위·회귀 테스트, 내부망의 외부 TCP/DNS 차단, health 200, 인증·Host·Origin 거부(401/421/403), 네 MCP 도구의 목록·실제 호출을 확인했습니다. 참고 파일, 파일명 변경, 요약 응답과 HTML 보고서도 호출 검증에 포함합니다. 최종 압축본 해시·소스 해시·실행 검증 결과는 압축본 옆의 `.sha256`, `.verification.json`에서 확인합니다. 이 결과는 반입 대상 Linux 서버·내부 CA·실제 Open WebUI/LLM 검증을 대체하지 않습니다.

## 검사 한계

부분 정적 검사이며 전체 저장소·Git diff·런타임·DAST·CVE DB·형식적 준수 판정은 범위에 없습니다. 기본 기준은 `sw-dev-security-49`이며 `all`은 명시 선택할 때만 적용합니다. 참고 파일·파일명 변경을 제공해도 전체 프로젝트 검증이 되지는 않습니다. `completed`, 0건, `summary`를 안전·완전 해결로 해석하지 않습니다.
