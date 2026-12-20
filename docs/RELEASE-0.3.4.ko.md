# KODA MCP 0.3.4 릴리스 안내

0.3.4는 여러 사용자가 함께 쓸 때의 처리량, 긴 입력의 검사 시간, 탐지 범위를 개선합니다. 인증·연결·응답 형식은 0.3.3과 같습니다.

## 1. 검사 2건 동시 실행

- 설치·패치 때 Docker의 CPU 수를 보고, 2개 이상이면 KODA 컨테이너에 CPU 2개를 주고 검사 2건을 동시에 실행합니다. CPU가 1개면 이전처럼 CPU 1개·검사 1건입니다(Docker는 호스트보다 많은 CPU 한도를 거부합니다). 값은 릴리스의 `deploy/runtime.env`의 `KODA_MCP_CPUS`에 기록되고 설치 출력에 `Concurrent scans: N`으로 표시됩니다. 검사 1건의 메모리는 약 35~42MB라 기존 512MB 한도 안입니다.
- 단일 검사도 자리가 없으면 최대 2초 기다린 뒤 `busy`를 반환합니다(이전에는 즉시 `busy`). 대기 요청은 비교·보고서와 합쳐 최대 4건입니다.
- 서버 설정 `KODA_MCP_MAX_CONCURRENT_SCANS`는 1~4만 허용하며 범위를 벗어나면 서버가 시작하지 않습니다.

## 2. 검사 속도 3~6배 개선

저장소 단위 검사를 염두에 두고 검사 엔진의 실행 경로를 줄였습니다. 탐지 룰과 결과는 바꾸지 않았습니다.

- **필수 문자열 게이트**: 각 정규식을 분석해 매치에 반드시 필요한 문자열(예: `eval`, `pickle.load`)을 뽑습니다. 파일에 그 문자열이 없으면 룰을 파일 단위로 건너뛰고, 있으면 그 문자열이 든 줄에서만 정규식을 실행합니다. 코드·비밀값 검사와 의미 분석에 적용했습니다.
- **주석 제거**: 따옴표·주석 기호가 없는 구간은 글자 단위 대신 한 번에 복사합니다.
- **데이터 흐름 분석**: 오염된 변수가 없을 때는 외부 입력 소스 문자열이 든 줄만 분석합니다.
- **DNS 룰**: 조회 함수 이름이 있는 줄에서만 비싼 정규식을 실행합니다.

| 입력 (개발 PC 측정, 서버는 더 느릴 수 있음) | 0.3.3 | 0.3.4 |
| --- | --- | --- |
| 실제 라이브러리 코드 223개 파일 3MB, 네 검사 합계 | 4.5초 | 1.0초 |
| 저장소 파일 20개 382KB, 요청 전체 | 0.43초 | 0.25초 |
| 2000바이트 줄로 채운 5MB(최악), 요청 전체 | 30초 | 3.2초 |

결과가 같은지 확인하기 위해, 게이트를 모두 끈 엔진과 켠 엔진을 Go·C·C#·Ruby·셸·Python·JS·TS 실제 파일 1,034개와 무작위 입력 400개에 돌렸습니다. 발견 4,818건이 순서까지 같았습니다. 대소문자 무시 비교에서 `casefold`와 다르게 처리되는 문자(İ, ı)는 따로 맞췄습니다.

## 3. 하드코딩된 비밀값 탐지 보강

기존에는 줄 맨 앞의 `password=`처럼 이름만 있는 형태를 잡았습니다. 이제 같은 룰(`secret.generic-assignment`)이 다음도 잡습니다.

| 형태 | 예 |
| --- | --- |
| 접두어가 붙은 이름 | `DB_PASSWORD`, `spring.datasource.password`, `dbPassword`, `SECRET_KEY`, `API_TOKEN` |
| 선언·내보내기 | `const`, `String`, `private static final`, `val`, `:=`, `export`, `ENV`, `set` |
| 언어별 형태 | PHP `define('DB_PASSWORD', …)`, SQL `IDENTIFIED BY '…'`·`PASSWORD '…'`, PowerShell `ConvertTo-SecureString '…' -AsPlainText` |

오탐을 줄이려고 다음은 제외합니다.

- 코드 파일에서는 따옴표로 감싼 리터럴만 봅니다. 따옴표 없는 값은 설정·스크립트 파일(`.properties`, `.env`, YAML, INI, TOML, 셸, Dockerfile)에서만 봅니다.
- `$VAR`, `${VAR}`, `%VAR%`, `{{ … }}`, `<…>`, 함수 호출, `ENV_NAME` 형태의 값, 기존 자리표시자(`changeme` 등)는 제외합니다.

## 4. 셸·PowerShell·SQL·Svelte 검사

이전에는 셸·SQL은 비밀값·설정 검사만 했고 코드 검사를 하지 않았습니다. PowerShell은 텍스트 파일로도 인식하지 않아 아무 검사도 하지 않았습니다. 원본 KODA 엔진에 이 언어용 룰이 없었기 때문입니다. 새 룰은 기존 룰 ID와 표준 매핑을 그대로 씁니다.

| 파일 | 룰 | 탐지 |
| --- | --- | --- |
| `.sh` `.bash` `.zsh` | 명령어 삽입 (I-05) | `eval "$x"`, `sh -c "… $1"` |
| | 인증서 검증 비활성화 (S-11) | `curl -k`, `wget --no-check-certificate`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `GIT_SSL_NO_VERIFY`, `http.sslVerify false` |
| | 부적절한 권한 (S-03) | `chmod 777`, `chmod o+w` 등 누구나 쓸 수 있는 권한 |
| | 원격 스크립트 실행 (S-15) | `curl … \| sudo bash` |
| `.ps1` `.psm1` | 명령어 삽입 (I-05) | `Invoke-Expression $x`, `$x \| iex` |
| | 인증서 검증 비활성화 (S-11) | `-SkipCertificateCheck`, `ServerCertificateValidationCallback = {$true}` |
| | 부적절한 권한 (S-03) | `icacls … /grant Everyone:F` |
| | 원격 스크립트 실행 (S-15) | `iwr … \| iex`, `IEX (…).DownloadString(…)` |
| `.sql` | 동적 SQL (I-01) | `EXEC('…' + @x)`, `EXEC(@sql)`, `SET @sql = 'SELECT …' + @x`, `EXECUTE '…' \|\| x`, `PREPARE … FROM CONCAT(…)` |
| | 부적절한 권한 (S-03) | `GRANT ALL … ON *.*`, `GRANT … TO PUBLIC`, `GRANT ALL … @'%'` |
| `.svelte` | Vue와 같은 검사 | `<script>` 안의 코드. 템플릿의 `{@html}`은 검사하지 않음(Vue `v-html`도 기존부터 미검사) |

- 주석(`#`, `--`, `/* */`, `<# #>`)은 검사하지 않습니다. 셸의 `$#`, `${#arr}`은 주석으로 보지 않습니다.
- 흔한 정상 관용구는 제외합니다: `eval "$(ssh-agent -s)"` 같은 초기화, 작은따옴표 안의 `sh -c '… $1' _ x`, `curl … | python3 -c/-m`(JSON 처리), `chmod 1777`(sticky 공유 디렉터리), 값이 키·헤더 이름인 상수(`ACCESS_TOKEN = "access_token"`).
- 알려진 한계: 셸 heredoc 본문과 MySQL `#` 주석은 코드로 검사합니다. SQL·셸 문자열의 `\` 처리 차이로 드물게 주석이 코드로 보일 수 있습니다.
- 모든 새 결과는 `needs_review`입니다. 실제 위험 여부는 실행 문맥을 확인해야 합니다.

## 검증

- 단위 테스트 215개. 새 룰의 탐지 33건·정상 사례 9묶음, 적대적 긴 줄에서 정규식 시간 상한을 포함합니다.
- 개발 중 접두어 패턴에서 지수적 백트래킹을 발견해 고쳤고, 같은 회귀를 막는 테스트를 추가했습니다.
- 별도 코드 리뷰에서 나온 오탐(위 관용구), 줄 안 두 번째 비밀값 미마스킹, 한 줄에 AWS 키가 여럿일 때 하나만 보고되던 문제, CPU 1개 서버의 기동 실패 위험을 고쳤습니다.
- 이 저장소의 셸 스크립트 5개에서 새 룰 오탐은 없었습니다. 실제 사내 코드에서의 오탐률은 아직 확인하지 않았습니다.

## 적용

0.3.3과 같은 `patch.sh` 명령을 그대로 실행합니다(`--remove-pc-token`을 쓰고 있다면 계속 붙입니다). CPU·동시 실행 설정은 업그레이드 때 서버 CPU 수에 맞춰 정해집니다.
