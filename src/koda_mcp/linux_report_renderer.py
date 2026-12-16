"""KODA Linux source HTML rendering subset. Generated; do not edit.

Upstream: sec-chk 95f3726152b6754d8ed861cc3902c2ce1efc70bd
Source: platforms/shared/python/security_scanner/reporting.py
Source SHA-256: 4cdacb3937ef3d8d6c8cadd2320196c57ddd076561a157faa28fa1b9f8a5b485
Copyright 2026 jhny-kor. Apache-2.0; see LICENSE and NOTICE.
Only source HTML presentation is included. The caller supplies a bounded payload.
"""
from __future__ import annotations

import html
import re

DEFAULT_STANDARD = "local"


DEFAULT_STANDARD_CATEGORY = "all"


SW49_SUPPORT_LEVELS = ("automated", "partial", "manual-review", "unsupported")


SW49_STATUSES = ("PASS", "VULNERABLE", "NEEDS_REVIEW", "UNSUPPORTED", "NOT_APPLICABLE", "NOT_SCANNED")


TRANSLATIONS = {
    "en": {
        "html_lang": "en",
        "title": "KODA",
        "generated": "Generated",
        "risk_score": "Risk score",
        "targets": "Targets",
        "findings": "Findings",
        "filters": "Filters",
        "help": "Help",
        "dashboard": "Dashboard",
        "screen_quality": "Screen Quality",
        "screen_quality_title": "Screen Quality Scan",
        "screen_quality_intro": "Check screen source separately from security findings: accessibility, standards, form controls, links, sensitive text, and system path exposure.",
        "screen_quality_run": "Quality Check",
        "screen_quality_done": "Screen quality scan complete",
        "screen_quality_note": "Uses only the screen_quality category. Choose a project folder with HTML, JSP, CLX, JS, TS, Vue, or React source.",
        "help_title": "Security Standards Help",
        "help_intro": "Review each selectable standard, what KODA checks locally, and links to the official source.",
        "coverage_matrix": "Coverage Matrix",
        "coverage": "Coverage",
        "publication_info": "Issuer / release",
        "official_links": "Official links",
        "check_categories": "Check criteria",
        "mapped_checks": "mapped checks",
        "auto_supported": "automatic",
        "automatic_coverage": "automatic checks",
        "external_required": "external integration required",
        "evidence_required": "evidence review required",
        "local_coverage": "automatic checks",
        "rule_details": "Rule Details",
        "related_standards": "Related standards",
        "no_related_standards": "No standard mapping recorded.",
        "dependency_components": "Components",
        "download_sbom": "Download SBOM",
        "sbom_format": "SBOM format",
        "sbom_cyclonedx_16": "CycloneDX 1.6 (JSON)",
        "sbom_spdx_23": "SPDX 2.3 (JSON)",
        "sbom_nis_10": "NIS-SBOM 1.0 (CSV)",
        "settings": "Settings",
        "settings_title": "Check rule settings",
        "settings_intro": "Turn individual rules on or off. Disabled rules are excluded from scan results.",
        "settings_tab_security": "Security check",
        "settings_tab_quality": "Quality check",
        "settings_loading": "Loading rules…",
        "settings_reset": "Enable all",
        "settings_disable_all": "Disable all",
        "settings_expand_all": "Expand all",
        "settings_collapse_all": "Collapse all",
        "download_report": "Report",
        "download_format_prompt": "Choose a format to save",
        "download_standard_label": "Standard",
        "download_all": "All findings",
        "download_cancel": "Cancel",
        "download_md": "Markdown",
        "download_xlsx": "Excel (xlsx)",
        "download_hwpx": "Hangul (hwpx)",
        "download_pdf": "PDF",
        "download_html": "HTML (CLI summary + detail)",
        "download_report_empty": "Run a scan first to download a report.",
        "download_future_title": "Format support notice",
        "download_future_support": "The selected format uses the current findings and standard. If it is unavailable, use the CLI report export.",
        "download_notice_close": "Close",
        "sbom_unavailable": "No dependency components available for SBOM.",
        "osv_toggle": "OSV/CVE + KEV/EPSS lookup",
        "osv_network_note": "Queries exact dependency versions through OSV.dev and enriches CVEs with CISA KEV and FIRST EPSS priority data.",
        "host_toggle": "Check this computer (host posture)",
        "host_note": "Also checks this machine's security posture (disk encryption, firewall, system integrity, updates). Runs read-only OS commands.",
        "supported": "supported",
        "not_supported": "not supported",
        "scan_directory": "Scan Directory",
        "scan_standard": "Security Standard",
        "scan_standard_category": "Standard Category",
        "scan_path_placeholder": "No folder selected",
        "choose_folder": "Choose Folder",
        "scan_now": "Security Scan",
        "upload_scan_title": "Scan File or Archive",
        "upload_scan_now": "Analyze Upload",
        "upload_scan_note": "Scans one file or the extracted contents of ZIP, TAR, GZ, JAR, WAR, and EAR archives. Archives are extracted to temporary storage and removed after the scan.",
        "upload_scan_required": "Choose a file or archive first.",
        "web_scan_title": "Scan Website (Live)",
        "web_url_placeholder": "https://example.com",
        "web_scan_now": "Scan URL",
        "web_scan_note": "Checks live security headers, TLS, cookies, and CORS with read-only requests. Only scan sites you are authorized to test.",
        "web_crawl_options": "Crawl & login options",
        "web_select_all": "Select all options",
        "web_clear_all": "Clear all options",
        "web_crawl_enable": "Crawl sub-pages (same host)",
        "web_render_enable": "Render JS for SPA links (needs 'render' extra)",
        "web_discover_assets": "Mine JS bundles for routes/APIs",
        "web_capture_network": "Capture network requests (with render)",
        "web_interact": "Click elements to find routes (with render)",
        "web_scan_js_secrets": "Scan JS bundles for leaked secrets",
        "web_ingest_sitemap": "Ingest robots.txt / sitemap.xml",
        "web_probe_paths": "Probe sensitive paths (/.env, /.git ...)",
        "web_active": "Active verify (XSS/SQLi/redirect payloads — authorized only)",
        "web_intrusive": "Intrusive (blind SQLi/RCE timing, JSON fuzz, stored XSS — staging only)",
        "web_exploit": "Proof-of-impact (extract one read-only evidence value — staging only)",
        "web_oob": "OOB collector HOST:PORT (confirm blind SSRF/RCE; target-reachable address)",
        "web_compare_unauth": "Access-control check: compare vs unauthenticated",
        "web_secondary_label": "Second account cookie/header (cross-account IDOR/BOLA)",
        "web_secondary_placeholder": "Cookie: sid=second-account",
        "web_api_spec_label": "API spec (OpenAPI/HAR/Postman JSON) to scan its GET endpoints",
        "web_api_spec_placeholder": "{ \"openapi\": \"3.0.0\", ... }",
        "web_seeds_label": "Extra routes to scan (one URL/path per line)",
        "web_seeds_placeholder": "/help\n/api/items",
        "web_allowed_origins_label": "Allowed origins (one exact http(s) origin per line; credentials are never forwarded)",
        "web_allowed_origins_placeholder": "https://api.example.com",
        "web_login_legend": "Login (optional)",
        "web_login_url": "Login form URL",
        "web_login_user": "Username",
        "web_login_pass": "Password",
        "web_headers_label": "Cookie / headers (one 'Name: value' per line)",
        "web_headers_placeholder": "Cookie: session=...",
        "web_pages_scanned": "pages scanned",
        "zap_scan_title": "OWASP ZAP Deep Scan (Docker)",
        "zap_scan_now": "Run ZAP Scan",
        "zap_scan_note": "Runs a ZAP Automation plan (spider + optional AJAX spider + optional active scan) via Docker. Active scan sends attack traffic — authorized targets only.",
        "zap_options_label": "ZAP options",
        "zap_ajax": "AJAX spider (render JS-heavy apps)",
        "zap_active": "Active scan (sends attack traffic)",
        "zap_authorized": "I own or am explicitly authorized to actively test this target",
        "zap_merge": "Merge results into the current report (combine with the code scan)",
        "zap_include_label": "Include paths (one regex per line, e.g. https://site/.*)",
        "zap_exclude_label": "Exclude paths (one regex per line, e.g. https://site/logout.*)",
        "zap_login_legend": "Authenticated scan (optional): scan behind a login",
        "zap_need_authorization": "Enable the authorization checkbox before running an active scan.",
        "prevention_kit_title": "Prevention Kit",
        "prevention_kit_note": "Writes baseline guardrails into the selected folder above.",
        "prevention_apply_toolkit": "Apply guardrail files",
        "prevention_install_hook": "Install pre-commit hook",
        "prevention_create_ignore": "Create ignore template",
        "prevention_need_folder": "Choose a folder above first.",
        "prevention_running": "Applying prevention kit...",
        "prevention_done": "Prevention kit applied",
        "prevention_written": "written",
        "prevention_kept": "kept existing",
        "prevention_failed": "Prevention kit failed",
        "discover_projects": "Discover projects",
        "scan_status_idle": "Ready",
        "scan_status_running": "Scanning...",
        "scan_status_done": "Scan complete",
        "scan_status_failed": "Scan failed",
        "scan_category_not_supported": "not yet supported",
        "folder_selection_cancelled": "Folder selection cancelled.",
        "folder_selection_failed": "Folder selection failed",
        "folder_selected": "Folder selected",
        "server_required": "Run python3 -m security_scanner app and open the local dashboard.",
        "search_placeholder": "Search title, rule, path, evidence",
        "reset": "Reset",
        "project_risk": "Project Risk",
        "severity_distribution": "Severity Distribution",
        "severity": "Severity",
        "finding": "Finding",
        "target": "Target",
        "location": "Location",
        "evidence": "Evidence",
        "action": "Action",
        "source_context": "Source context",
        "source_context_unavailable": "Source context is unavailable for this finding.",
        "problem_location": "Problem location",
        "no_findings_display": "No findings to display.",
        "no_findings_filter": "No findings match the current filters.",
        "sw49_heading": "SW Development Security 49 Control Status",
        "sw49_intro": "All 49 official implementation-stage weaknesses. Controls without automated coverage are never marked PASS.",
        "sw49_zero_note": "No vulnerable items were detected within the checks that actually ran. Partial, not-applicable, and not-scanned controls must be interpreted separately; this does not mean all 49 controls are satisfied.",
        "sw49_columns": {
            "official_id": "Official item (KODA ID)",
            "category": "Type",
            "title": "Weakness",
            "cwe": "CWE",
            "support": "Support",
            "executed": "Executed",
            "status": "Verdict",
            "rules": "KODA rules",
            "finding_count": "Findings",
            "evidence": "Evidence",
            "notes": "Limitations",
        },
        "sw49_status_labels": {
            "PASS": "Pass",
            "VULNERABLE": "Vulnerable",
            "NEEDS_REVIEW": "Needs review",
            "UNSUPPORTED": "Unsupported",
            "NOT_APPLICABLE": "Not applicable",
            "NOT_SCANNED": "Not scanned",
        },
        "sw49_support_labels": {
            "automated": "Automated",
            "partial": "Partial",
            "manual-review": "Manual review",
            "unsupported": "Unsupported",
        },
        "sw49_summary_labels": {
            "total": "Official controls",
            "automated": "Automated",
            "partial": "Partial",
            "manual-review": "Manual review",
            "unsupported": "Unsupported",
        },
        "sw49_executed_yes": "Run",
        "sw49_executed_no": "Not run",
        "no_targets_recorded": "No targets recorded.",
        "all_severities": "All severities",
        "all_categories": "All categories",
        "all_targets": "All targets",
        "all_locations": "All locations",
        "risk_score_metric": "Risk Score",
        "risk_score_sub": "weighted local score",
        "risk_score_formula": "Calculation uses context-confirmed findings only: critical 100, high 40, medium 10, low 3, info 1.",
        "critical_sub": "immediate review",
        "high_sub": "near-term fix",
        "medium_sub": "planned remediation",
        "low_info_metric": "Low + Info",
        "low_info_sub": "hygiene backlog",
        "blocking": "Blocking",
        "blocking_sub": "critical or high",
        "remediate": "Remediate",
        "review_this_finding": "Review this finding.",
        "summary_link": "Summary",
        "finding_singular": "finding",
        "finding_plural": "findings",
        "unknown": "unknown",
        "report_heading": "Local Security Scan Report",
        "summary": "Summary",
        "total_findings": "Total findings",
        "scanned_targets": "Scanned targets",
        "no_threshold_findings": "No findings matched the selected severity threshold.",
        "rule": "Rule",
        "category": "Category",
        "why_it_matters": "Why it matters",
        "recommendation": "Recommendation",
        "severity_labels": {
            "critical": "Critical",
            "high": "High",
            "medium": "Medium",
            "low": "Low",
            "info": "Info",
        },
        "category_labels": {
            "secrets": "Secrets",
            "dependencies": "Dependencies",
            "configuration": "Configuration",
            "code": "Code Patterns",
            "prevention": "Prevention Guardrails",
            "screen_quality": "Screen Quality",
            "host": "Host Posture",
            "web": "Web Posture",
        },
    },
    "ko": {
        "html_lang": "ko",
        "title": "KODA",
        "generated": "생성 시각",
        "risk_score": "위험 점수",
        "targets": "점검 대상",
        "findings": "발견 항목",
        "filters": "필터",
        "help": "도움말",
        "dashboard": "대시보드",
        "screen_quality": "화면 품질",
        "screen_quality_title": "화면 품질 점검",
        "screen_quality_intro": "보안 발견 항목과 분리해 화면 소스의 접근성, 웹표준, 폼 컨트롤, 링크, 민감정보 및 시스템 경로 노출을 점검합니다.",
        "screen_quality_run": "품질점검",
        "screen_quality_done": "화면 품질 점검 완료",
        "screen_quality_note": "screen_quality 카테고리만 실행합니다. HTML, JSP, CLX, JS, TS, Vue, React 화면 소스가 있는 프로젝트 폴더를 선택하세요.",
        "help_title": "보안 점검 기준 도움말",
        "help_intro": "선택 가능한 보안 기준, 로컬 점검 범위, 공식 출처 링크를 확인합니다.",
        "coverage_matrix": "커버리지 매트릭스",
        "coverage": "점검 범위",
        "publication_info": "발행기관 / 판본",
        "official_links": "공식 링크",
        "check_categories": "점검 기준",
        "mapped_checks": "매핑된 점검",
        "auto_supported": "자동",
        "automatic_coverage": "자동 점검",
        "external_required": "외부 연동 필요",
        "evidence_required": "증적 확인 필요",
        "local_coverage": "자동 점검",
        "rule_details": "룰 상세 도움말",
        "related_standards": "관련 보안 기준",
        "no_related_standards": "연결된 기준 매핑이 없습니다.",
        "dependency_components": "컴포넌트",
        "download_sbom": "SBOM 다운로드",
        "sbom_format": "SBOM 생성 형식",
        "sbom_cyclonedx_16": "CycloneDX 1.6 (JSON)",
        "sbom_spdx_23": "SPDX 2.3 (JSON)",
        "sbom_nis_10": "국정원 NIS-SBOM 1.0 (CSV)",
        "settings": "설정",
        "settings_title": "점검 규칙 설정",
        "settings_intro": "규칙을 개별적으로 켜거나 끌 수 있습니다. 끈 규칙은 점검 결과에서 제외됩니다.",
        "settings_tab_security": "보안점검",
        "settings_tab_quality": "품질점검",
        "settings_loading": "규칙을 불러오는 중…",
        "settings_reset": "모두 사용",
        "settings_disable_all": "모두 해제",
        "settings_expand_all": "+",
        "settings_collapse_all": "−",
        "download_report": "보고서",
        "download_format_prompt": "저장할 형식을 선택하세요",
        "download_standard_label": "기준",
        "download_all": "전체",
        "download_cancel": "취소",
        "download_md": "마크다운",
        "download_xlsx": "엑셀 (xlsx)",
        "download_hwpx": "한글 (hwpx)",
        "download_pdf": "PDF",
        "download_html": "HTML (CLI 요약 + 상세)",
        "download_report_empty": "먼저 점검을 실행한 뒤 결과를 다운로드하세요.",
        "download_future_title": "형식 지원 안내",
        "download_future_support": "선택한 기준과 현재 결과를 반영해 내보냅니다. 형식을 사용할 수 없으면 CLI 보고서 내보내기를 이용하세요.",
        "download_notice_close": "닫기",
        "sbom_unavailable": "SBOM으로 내보낼 의존성 컴포넌트가 없습니다.",
        "osv_toggle": "OSV/CVE + KEV/EPSS 조회",
        "osv_network_note": "정확한 의존성 버전을 OSV.dev로 조회하고 CVE에 CISA KEV와 FIRST EPSS 우선순위 정보를 덧붙입니다.",
        "host_toggle": "이 컴퓨터 점검 (호스트 보안 상태)",
        "host_note": "이 기기의 보안 상태(디스크 암호화, 방화벽, 시스템 무결성, 업데이트)도 함께 점검합니다. 읽기 전용 OS 명령을 실행합니다.",
        "supported": "지원",
        "not_supported": "미지원",
        "scan_directory": "점검 경로",
        "scan_standard": "보안 기준",
        "scan_standard_category": "기준 카테고리",
        "scan_path_placeholder": "선택된 폴더 없음",
        "choose_folder": "폴더 선택",
        "scan_now": "보안 점검",
        "upload_scan_title": "파일·압축파일 점검",
        "upload_scan_now": "업로드 분석",
        "upload_scan_note": "파일 1개 또는 ZIP, TAR, GZ, JAR, WAR, EAR 압축 해제 내용을 점검합니다. 임시 저장 파일은 점검 후 삭제됩니다.",
        "upload_scan_required": "먼저 파일 또는 압축파일을 선택하세요.",
        "web_scan_title": "웹사이트 점검 (실시간)",
        "web_url_placeholder": "https://example.com",
        "web_scan_now": "URL 점검",
        "web_scan_note": "읽기 전용 요청으로 실시간 보안 헤더·TLS·쿠키·CORS를 점검합니다. 점검 권한이 있는 사이트에만 실행하세요.",
        "web_crawl_options": "크롤·로그인 옵션",
        "web_select_all": "옵션 전체 선택",
        "web_clear_all": "옵션 전체 해제",
        "web_crawl_enable": "하위 페이지 크롤 (같은 호스트)",
        "web_render_enable": "SPA 링크용 JS 렌더링 ('render' 확장 필요)",
        "web_discover_assets": "JS 번들에서 라우트/API 추출",
        "web_capture_network": "네트워크 요청 캡처 (렌더링 시)",
        "web_interact": "요소 클릭으로 라우트 탐색 (렌더링 시)",
        "web_scan_js_secrets": "JS 번들에서 유출 시크릿 스캔",
        "web_ingest_sitemap": "robots.txt / sitemap.xml 수집",
        "web_probe_paths": "민감 경로 프로브 (/.env, /.git ...)",
        "web_active": "능동 검증 (XSS/SQLi/리다이렉트 페이로드 — 권한 대상만)",
        "web_intrusive": "침투 (블라인드 SQLi/RCE 타이밍, JSON 퍼징, 저장형 XSS — staging만)",
        "web_exploit": "영향 실증 (읽기전용 증거 1건 추출 — staging만)",
        "web_oob": "OOB 수집기 HOST:PORT (블라인드 SSRF/RCE 확인; 대상이 닿는 주소)",
        "web_compare_unauth": "접근통제 점검: 비인증과 비교",
        "web_secondary_label": "두 번째 계정 쿠키/헤더 (계정 간 IDOR/BOLA)",
        "web_secondary_placeholder": "Cookie: sid=second-account",
        "web_api_spec_label": "API 스펙(OpenAPI/HAR/Postman JSON) — GET 엔드포인트 점검",
        "web_api_spec_placeholder": "{ \"openapi\": \"3.0.0\", ... }",
        "web_seeds_label": "추가 점검 경로 (한 줄에 URL/경로 하나)",
        "web_seeds_placeholder": "/help\n/api/items",
        "web_allowed_origins_label": "허용 Origin (한 줄에 정확한 http(s) Origin 하나, 인증정보는 전달하지 않음)",
        "web_allowed_origins_placeholder": "https://api.example.com",
        "web_login_legend": "로그인 (선택)",
        "web_login_url": "로그인 폼 URL",
        "web_login_user": "아이디",
        "web_login_pass": "비밀번호",
        "web_headers_label": "쿠키 / 헤더 (한 줄에 'Name: value')",
        "web_headers_placeholder": "Cookie: session=...",
        "web_pages_scanned": "페이지 점검",
        "zap_scan_title": "OWASP ZAP 심층 점검 (Docker)",
        "zap_scan_now": "ZAP 점검 실행",
        "zap_scan_note": "Docker로 ZAP Automation 계획(스파이더 + 선택적 AJAX 스파이더 + 선택적 능동 점검)을 실행합니다. 능동 점검은 실제 공격 트래픽을 보내므로 권한이 있는 대상에만 사용하세요.",
        "zap_options_label": "ZAP 옵션",
        "zap_ajax": "AJAX 스파이더 (JS 위주 앱 렌더링)",
        "zap_active": "능동 점검 (공격 트래픽 전송)",
        "zap_authorized": "본인이 소유했거나 명시적으로 능동 점검 허가를 받은 대상입니다",
        "zap_merge": "현재 보고서에 결과 통합 (코드 점검 결과와 합치기)",
        "zap_include_label": "포함 경로 (한 줄당 정규식, 예: https://site/.*)",
        "zap_exclude_label": "제외 경로 (한 줄당 정규식, 예: https://site/logout.*)",
        "zap_login_legend": "인증 점검 (선택): 로그인 이후 화면 점검",
        "zap_need_authorization": "능동 점검을 실행하려면 먼저 권한 확인란을 선택하세요.",
        "prevention_kit_title": "예방 키트",
        "prevention_kit_note": "위에서 선택한 폴더에 기본 예방 가드레일 파일을 생성합니다.",
        "prevention_apply_toolkit": "가드레일 파일 생성",
        "prevention_install_hook": "커밋 전 차단 훅 설치",
        "prevention_create_ignore": "예외 템플릿 생성",
        "prevention_need_folder": "먼저 위에서 폴더를 선택하세요.",
        "prevention_running": "예방 키트를 적용하고 있습니다...",
        "prevention_done": "예방 키트 적용 완료",
        "prevention_written": "생성",
        "prevention_kept": "기존 유지",
        "prevention_failed": "예방 키트 실패",
        "discover_projects": "하위 프로젝트 탐색",
        "scan_status_idle": "대기 중",
        "scan_status_running": "점검 중...",
        "scan_status_done": "점검 완료",
        "scan_status_failed": "점검 실패",
        "scan_category_not_supported": "아직 미지원",
        "folder_selection_cancelled": "폴더 선택이 취소되었습니다.",
        "folder_selection_failed": "폴더 선택 실패",
        "folder_selected": "폴더 선택됨",
        "server_required": "python3 -m security_scanner app으로 로컬 대시보드를 열어주세요.",
        "search_placeholder": "제목, 규칙, 경로, 근거 검색",
        "reset": "초기화",
        "project_risk": "프로젝트 위험도",
        "severity_distribution": "심각도 분포",
        "severity": "심각도",
        "finding": "발견 항목",
        "target": "대상",
        "location": "위치",
        "evidence": "근거",
        "action": "조치",
        "source_context": "소스 원문 문맥",
        "source_context_unavailable": "이 항목의 소스 원문 문맥을 읽을 수 없습니다.",
        "problem_location": "문제 위치",
        "no_findings_display": "표시할 발견 항목이 없습니다.",
        "no_findings_filter": "현재 필터와 일치하는 발견 항목이 없습니다.",
        "sw49_heading": "소프트웨어 개발보안 49 기준 현황",
        "sw49_intro": "공식 구현단계 보안약점 49개 전체 상태입니다. 자동 점검이 없는 기준은 통과로 표시하지 않습니다.",
        "sw49_zero_note": "현재 실행된 점검 범위에서는 취약 항목이 탐지되지 않았습니다. 부분 점검·해당 없음·미실행 기준은 별도로 확인해야 하며, 전체 49개 기준의 준수를 의미하지 않습니다.",
        "sw49_columns": {
            "official_id": "공식 항목 (KODA ID)",
            "category": "분류",
            "title": "기준명",
            "cwe": "CWE",
            "support": "지원 수준",
            "executed": "실행 상태",
            "status": "판정",
            "rules": "연결 룰",
            "finding_count": "발견 건수",
            "evidence": "근거",
            "notes": "제한사항",
        },
        "sw49_status_labels": {
            "PASS": "통과",
            "VULNERABLE": "취약",
            "NEEDS_REVIEW": "수동 검토 필요",
            "UNSUPPORTED": "미지원",
            "NOT_APPLICABLE": "해당 없음",
            "NOT_SCANNED": "미실행",
        },
        "sw49_support_labels": {
            "automated": "자동",
            "partial": "부분 자동",
            "manual-review": "수동 검토",
            "unsupported": "미지원",
        },
        "sw49_summary_labels": {
            "total": "공식 기준",
            "automated": "자동 지원",
            "partial": "부분 지원",
            "manual-review": "수동 검토",
            "unsupported": "미지원",
        },
        "sw49_executed_yes": "실행됨",
        "sw49_executed_no": "미실행",
        "no_targets_recorded": "기록된 대상이 없습니다.",
        "all_severities": "모든 심각도",
        "all_categories": "모든 종류",
        "all_targets": "모든 대상",
        "all_locations": "모든 위치",
        "risk_score_metric": "위험 점수",
        "risk_score_sub": "가중 로컬 점수",
        "risk_score_formula": "계산: 문맥 확인된 항목만 치명 100점, 높음 40점, 중간 10점, 낮음 3점, 정보 1점씩 합산합니다.",
        "critical_sub": "즉시 검토",
        "high_sub": "빠른 수정 필요",
        "medium_sub": "계획된 조치",
        "low_info_metric": "낮음 + 정보",
        "low_info_sub": "보안 위생 백로그",
        "blocking": "차단 항목",
        "blocking_sub": "치명 또는 높음",
        "remediate": "조치 보기",
        "review_this_finding": "이 발견 항목을 검토하세요.",
        "summary_link": "요약으로 돌아가기",
        "finding_singular": "건",
        "finding_plural": "건",
        "unknown": "알 수 없음",
        "report_heading": "로컬 보안 점검 리포트",
        "summary": "요약",
        "total_findings": "전체 발견 항목",
        "scanned_targets": "점검 대상",
        "no_threshold_findings": "선택한 심각도 기준에 해당하는 발견 항목이 없습니다.",
        "rule": "규칙",
        "category": "종류",
        "why_it_matters": "중요한 이유",
        "recommendation": "권장 조치",
        "severity_labels": {
            "critical": "치명",
            "high": "높음",
            "medium": "중간",
            "low": "낮음",
            "info": "정보",
        },
        "category_labels": {
            "secrets": "비밀값",
            "dependencies": "의존성",
            "configuration": "설정",
            "code": "코드 패턴",
            "prevention": "예방 가드레일",
            "screen_quality": "화면 품질",
            "host": "호스트 보안 상태",
            "web": "웹 보안 상태",
        },
    },
}


_KODA_LOGO_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3 5 6v5c0 4.6 2.8 8.2 7 10 4.2-1.8 7-5.4 7-10V6l-7-3Z"/><path d="m9 12 2 2 4-5"/></svg>'


_SOURCE_MAIN_EXTRA_CSS = """
.report-brand{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:26px}.report-brand .brand{display:flex;align-items:center;gap:12px}.report-brand .brand-copy strong{display:block;color:#10233f;font-size:17px;letter-spacing:-.02em}.report-brand .brand-copy span{display:block;color:#60708a;font-size:12px;font-weight:500;letter-spacing:0;text-transform:none}.report-header-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.report-mode{display:inline-flex;align-items:center;height:36px;padding:0 12px;border:1px solid #b8cdf1;border-radius:999px;color:#0b3b89;background:#edf4ff;font-size:11px;font-weight:800;letter-spacing:.04em}.report-brand .koda-main-classification-badge{margin-left:0}.koda-main-classification-badge{min-height:46px;padding:9px 18px;font-size:14px}.source-main-filters{display:grid;grid-template-columns:minmax(240px,1.6fr) repeat(3,minmax(150px,1fr));gap:10px;margin:18px 0 0;padding:14px;border:1px solid #dce4ee;border-radius:16px;background:#fff;box-shadow:0 8px 20px rgba(15,35,64,.04)}
.source-main-filters label{display:grid;gap:5px;color:#60708a;font-size:11px;font-weight:800}.source-main-filters input,.source-main-filters select{width:100%;min-height:42px;border:1px solid #cbd6e5;border-radius:10px;padding:0 11px;background:#fff;color:#10233f}.source-main-filter-count{grid-column:1/-1;color:#60708a;font-size:12px}.source-severity-panel{margin:18px 0 0;padding:20px;border:1px solid #dce4ee;border-radius:18px;background:#fff;box-shadow:0 8px 20px rgba(15,35,64,.04)}.source-severity-panel h2{margin:0;font-size:18px}.source-severity-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-top:14px}.source-severity-card{min-width:0;padding:14px;border:1px solid #e7edf4;border-radius:12px;background:#f8fafc}.source-severity-card strong{display:block;font-size:12px}.source-severity-card b{display:block;margin-top:3px;font-size:22px}.source-severity-locations{margin-top:8px;color:#60708a;font:11px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}@media(max-width:820px){.source-main-filters{grid-template-columns:1fr 1fr}.source-severity-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:520px){.source-main-filters{grid-template-columns:1fr}.source-severity-grid{grid-template-columns:1fr}}
.source-summary-wrap{min-width:0;max-width:100%;overflow-x:auto;padding:0 20px 20px}.source-summary-table{border-left:1px solid #dce4ee;border-right:1px solid #dce4ee}.source-summary-table th:first-child,.source-summary-table td:first-child{min-width:92px;white-space:nowrap}
.source-summary-table{table-layout:fixed}.source-summary-table th{position:relative}.source-criteria{display:block;white-space:pre-line}.source-verification{display:inline-flex;margin-top:6px;padding:3px 7px;border-radius:999px;background:#e8f4ff;color:#0b3b89;font-size:10px;font-weight:850}.source-verification--needs_review{background:#fff4d6;color:#7a5400}.source-location-list{display:grid;gap:5px}.source-location-list code{overflow-wrap:anywhere}.source-collapse-item[hidden],.source-collapse-toggle[hidden]{display:none!important}.source-collapse-controls{display:flex;gap:6px;margin-top:2px}.source-collapse-toggle{min-height:30px;padding:0 8px;border:1px solid #cbd6e5;border-radius:8px;color:#0b3b89;background:#fff;cursor:pointer;font-size:11px;font-weight:750}.source-severity-details{margin-top:8px}.source-severity-details summary{color:#0b3b89;font-size:11px;font-weight:800;cursor:pointer}.source-severity-locations{margin-top:7px;color:#60708a;font:11px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}.column-resizer{position:absolute;top:0;right:-5px;z-index:3;width:10px;height:100%;cursor:col-resize;touch-action:none;user-select:none}.column-resizer::after{content:"";position:absolute;top:24%;bottom:24%;left:4px;width:2px;border-radius:2px;background:transparent}.column-resizer:hover::after,.column-resizer:focus-visible::after{background:#1368e8}
.source-sw49-panel{overflow:hidden;margin-top:18px;border:1px solid #dce4ee;border-radius:18px;background:#fff;box-shadow:0 10px 28px rgba(15,35,64,.06)}.source-sw49-wrap{min-width:0;max-width:100%;overflow-x:auto;padding:0 20px 20px}.source-sw49-table{width:100%;min-width:1060px;border-collapse:separate;border-spacing:0;border:1px solid #dce4ee}.source-sw49-table th{padding:10px 12px;background:#f6f8fb;color:#4a5b73;text-align:left;font-size:11px}.source-sw49-table td{padding:11px 12px;border-top:1px solid #e7edf4;vertical-align:top}.source-sw49-table th:not(:last-child),.source-sw49-table td:not(:last-child){border-right:1px solid #e7edf4}.source-sw49-table tr[data-sw49-status="VULNERABLE"] td{background:#fff5f4}.sw49-summary{color:#0b3b89!important;font-weight:750}.sw49-zero-note{margin:0 20px 20px;padding:12px 14px;border-radius:10px;background:#fff8d8;color:#6c5200}
"""


_SOURCE_DETAIL_EXTRA_CSS = """
.report-brand{display:flex;align-items:center;justify-content:space-between;gap:16px;min-height:64px;margin-bottom:22px;padding:10px 0 16px;border-bottom:1px solid #dce4ee}.report-brand .brand{display:flex;align-items:center;gap:12px}.source-detail-mark{display:grid;place-items:center;width:44px;height:44px;border-radius:13px;color:#fff;background:linear-gradient(145deg,#1368e8,#0b3b89);font-size:18px;font-weight:900}.report-brand .brand-copy strong{display:block;color:#10233f;font-size:17px;letter-spacing:-.02em}.report-brand .brand-copy span{display:block;color:#60708a;font-size:12px;font-weight:500}.report-header-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.report-mode{display:inline-flex;align-items:center;height:36px;padding:0 12px;border:1px solid #b8cdf1;border-radius:999px;color:#0b3b89;background:#edf4ff;font-size:11px;font-weight:800;letter-spacing:.04em}.report-head-title{display:grid;gap:3px;margin-bottom:20px}.report-head-title small{color:#60708a;font-weight:800;letter-spacing:.04em}.report-head-title h1{margin:0;font-size:clamp(28px,4vw,46px);letter-spacing:-.04em}.external-classification-badge{display:inline-flex;align-items:center;min-height:46px;margin-left:0;padding:9px 18px;border:2px solid #ef4444;border-radius:0;color:#b42318;background:none;font-size:14px;font-weight:900;letter-spacing:.06em;white-space:nowrap}
.source-verification{display:inline-flex;padding:3px 7px;border-radius:999px;background:#e8f4ff;color:#0b3b89;font-size:10px;font-weight:850}.source-verification--needs_review{background:#fff4d6;color:#7a5400}
@media(max-width:760px){.report-brand{align-items:flex-start;flex-wrap:wrap}.external-classification-badge{margin-left:0}}
"""


_SOURCE_MAIN_FILTER_SCRIPT = '''<script>(function(){const q=document.getElementById("source-main-query"),severity=document.getElementById("source-main-severity"),location=document.getElementById("source-main-location"),standard=document.getElementById("source-main-standard"),count=document.getElementById("source-main-filter-count"),table=document.querySelector(".source-summary-table");if(!q||!severity||!location||!standard||!count||!table)return;const rows=[...table.querySelectorAll("tbody tr[data-source-group]")],labels={critical:"치명",high:"높음",medium:"중간",low:"낮음",info:"정보"};const apply=()=>{const query=q.value.trim().toLowerCase(),selectedSeverity=severity.value,selectedLocation=location.value,selectedStandard=standard.value;let visible=0;rows.forEach(row=>{const rowSeverity=row.dataset.severity||"",rowLocation=(row.cells[2]?.textContent||"").trim(),rowStandard=(row.cells[4]?.textContent||"").trim(),haystack=(row.dataset.search||row.textContent).toLowerCase();const hidden=!!((query&&!haystack.includes(query))||(selectedSeverity&&rowSeverity!==selectedSeverity)||(selectedLocation&&!rowLocation.includes(selectedLocation))||(selectedStandard&&!rowStandard.includes(selectedStandard)));row.hidden=hidden;if(!hidden)visible+=Number(row.dataset.findingCount||1)});count.textContent=`필터 결과 ${visible.toLocaleString()}건 / 전체 ${[...table.querySelectorAll("tbody tr[data-source-group]")].reduce((total,row)=>total+Number(row.dataset.findingCount||1),0).toLocaleString()}건`;};[q,severity,location,standard].forEach(control=>{control.addEventListener("input",apply);control.addEventListener("change",apply)});table.querySelectorAll(".column-resizer").forEach(handle=>{const index=Number(handle.dataset.columnIndex),column=table.querySelectorAll("col")[index];if(!column)return;const resize=width=>{const previous=column.getBoundingClientRect().width,next=Math.max(64,width);column.style.width=`${next}px`;table.style.width=`${Math.max(table.getBoundingClientRect().width+next-previous,table.parentElement.clientWidth)}px`};handle.addEventListener("pointerdown",event=>{event.preventDefault();const startX=event.clientX,startWidth=column.getBoundingClientRect().width;handle.setPointerCapture(event.pointerId);const move=current=>resize(startWidth+current.clientX-startX);handle.addEventListener("pointermove",move);handle.addEventListener("pointerup",()=>handle.removeEventListener("pointermove",move),{once:true})});handle.addEventListener("keydown",event=>{if(event.key==="ArrowLeft"||event.key==="ArrowRight"){event.preventDefault();resize(column.getBoundingClientRect().width+(event.key==="ArrowRight"?16:-16))}})});document.querySelectorAll(".source-collapse-controls").forEach(controls=>{const root=controls.parentElement,items=[...root.querySelectorAll(".source-collapse-item")],more=controls.querySelector(".source-collapse-more"),less=controls.querySelector(".source-collapse-less");more?.addEventListener("click",()=>{items.forEach(item=>item.hidden=false);more.hidden=true;if(less)less.hidden=false;more.setAttribute("aria-expanded","true")});less?.addEventListener("click",()=>{items.forEach((item,index)=>item.hidden=index>=3);more.hidden=false;if(less)less.hidden=true;more.setAttribute("aria-expanded","false")})});apply();})();</script>'''


def _labels(language: str) -> dict[str, object]:
    return TRANSLATIONS.get(language, TRANSLATIONS["en"])


def _payload_sw49(payload: dict[str, object]) -> dict[str, object] | None:
    sw49 = payload.get("sw49")
    if isinstance(sw49, dict) and isinstance(sw49.get("controls"), list) and sw49["controls"]:
        return sw49
    return None


def _sw49_display_row(entry: dict[str, object], language: str) -> dict[str, str]:
    labels = _labels(language)
    status_labels = labels.get("sw49_status_labels", {})
    support_labels = labels.get("sw49_support_labels", {})
    category_labels = entry.get("category_labels", {})
    title = entry.get("title", {})
    notes = entry.get("notes", {})
    status = str(entry.get("status", ""))
    support = str(entry.get("support_level", ""))
    guide_id = str(entry.get("guide_id", "")).strip()
    koda_id = str(entry.get("official_id", "")).strip()
    display_id = f"{guide_id} ({koda_id})" if guide_id and koda_id else guide_id or koda_id
    if status == "NOT_APPLICABLE":
        executed = str(status_labels.get(status, status)) if isinstance(status_labels, dict) else status
    else:
        executed = str(labels.get("sw49_executed_yes", "Run")) if entry.get("executed") else str(labels.get("sw49_executed_no", "Not run"))
    return {
        "official_id": display_id,
        "category": str(category_labels.get(language) or category_labels.get("en") or entry.get("category_id", "")) if isinstance(category_labels, dict) else str(entry.get("category_id", "")),
        "title": str(title.get(language) or title.get("en") or "") if isinstance(title, dict) else str(title),
        "cwe": ", ".join(str(item) for item in entry.get("cwe_ids", [])),
        "support": str(support_labels.get(support, support)) if isinstance(support_labels, dict) else support,
        "executed": executed,
        "status": str(status_labels.get(status, status)) if isinstance(status_labels, dict) else status,
        "rules": ", ".join(str(item) for item in entry.get("rule_ids", [])),
        "finding_count": str(entry.get("finding_count", 0)),
        "evidence": ", ".join(str(item) for item in entry.get("evidence", [])),
        "notes": str(notes.get(language) or notes.get("en") or "") if isinstance(notes, dict) else "",
    }


def _sw49_summary_lines(sw49: dict[str, object], language: str) -> list[str]:
    labels = _labels(language)
    summary_labels = labels.get("sw49_summary_labels", {})
    status_labels = labels.get("sw49_status_labels", {})
    support_counts = sw49.get("support_counts", {})
    status_counts = sw49.get("status_counts", {})
    lines = [f"- {summary_labels.get('total', 'Official controls')}: {sw49.get('total', 0)}"]
    if isinstance(support_counts, dict):
        for level in SW49_SUPPORT_LEVELS:
            lines.append(f"- {summary_labels.get(level, level)}: {support_counts.get(level, 0)}")
    if isinstance(status_counts, dict):
        for status in SW49_STATUSES:
            lines.append(f"- {status_labels.get(status, status)}: {status_counts.get(status, 0)}")
    return lines


def _source_sw49_table_markup(payload: dict[str, object], language: str) -> str:
    sw49 = _payload_sw49(payload)
    if not sw49:
        return ""
    labels = _labels(language)
    is_ko = language == "ko"
    heading = str(labels.get("sw49_heading", "소프트웨어 개발보안 49 기준 현황"))
    intro = str(labels.get("sw49_intro", ""))
    summary = " · ".join(line.lstrip("- ") for line in _sw49_summary_lines(sw49, language))
    columns = (
        ("공식 항목 (KODA ID)", "기준명", "CWE", "지원 수준", "실행 상태", "판정", "발견 건수")
        if is_ko
        else ("Official item (KODA ID)", "Weakness", "CWE", "Support", "Executed", "Verdict", "Findings")
    )
    head = "".join(f"<th>{html.escape(column)}</th>" for column in columns)
    rows: list[str] = []
    for entry in sw49.get("controls", ()):
        if not isinstance(entry, dict):
            continue
        row = _sw49_display_row(entry, language)
        control_id = str(entry.get("control_id") or "")
        status = str(entry.get("status") or "")
        values = (
            row["official_id"],
            row["title"],
            row["cwe"],
            row["support"],
            row["executed"],
            row["status"],
            row["finding_count"],
        )
        cells = "".join(f"<td>{html.escape(value)}</td>" for value in values)
        rows.append(
            f'<tr data-sw49-control="{html.escape(control_id, quote=True)}" '
            f'data-sw49-status="{html.escape(status, quote=True)}">{cells}</tr>'
        )
    zero_note = ""
    status_counts = sw49.get("status_counts")
    if isinstance(status_counts, dict) and not status_counts.get("VULNERABLE"):
        zero_note = f'<p class="sw49-zero-note">{html.escape(str(labels.get("sw49_zero_note", "")))}</p>'
    return (
        '<section class="source-sw49-panel">'
        f'<div class="source-summary-head"><h2>{html.escape(heading)}</h2><p>{html.escape(intro)}</p>'
        f'<p class="sw49-summary">{html.escape(summary)}</p></div>'
        '<div class="source-sw49-wrap"><table class="source-sw49-table"><thead><tr>'
        f'{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>{zero_note}</section>'
    )


def _render_html_main(payload: dict[str, object], language: str, detail_href: str) -> str:
    summary = payload.get("summary", {})
    if not isinstance(summary, dict):
        summary = {}
    scan = payload.get("scan", {})
    if not isinstance(scan, dict):
        scan = {}
    standards = payload.get("standards", [])
    standard_label = str(scan.get("standard", DEFAULT_STANDARD))
    category_label = str(scan.get("standard_category", DEFAULT_STANDARD_CATEGORY))
    for item in standards:
        if isinstance(item, dict) and item.get("id") == standard_label:
            localized = item.get("labels", {})
            if isinstance(localized, dict):
                standard_label = str(localized.get(language, localized.get("en", standard_label)))
            for category in item.get("categories", ()):
                if isinstance(category, dict) and category.get("id") == category_label:
                    category_labels = category.get("labels", {})
                    if isinstance(category_labels, dict):
                        category_label = str(category_labels.get(language, category_labels.get("en", category_label)))
                    break
            break

    is_ko = language == "ko"
    is_library = scan.get("kind") == "library"
    title = ("라이브러리 취약점 분석 요약" if is_ko else "Library Vulnerability Summary") if is_library else ("소스 보안 분석 요약" if is_ko else "Source Security Scan Summary")
    eyebrow = ("KODA · 라이브러리 취약점" if is_ko else "KODA · LIBRARY VULNERABILITY") if is_library else ("KODA · 정적 분석" if is_ko else "KODA · STATIC ANALYSIS")
    intro = "요약을 확인한 뒤 전체 취약점과 근거는 상세 보고서에서 확인하세요." if is_ko else "Review the summary first, then open the detailed findings and evidence."
    target_text = "대상" if is_ko else "Target"
    standard_text = "기준" if is_ko else "Standard"
    category_text = "범주" if is_ko else "Category"
    generated_text = "생성" if is_ko else "Generated"
    languages_text = "분석 언어" if is_ko else "Analyzed languages"
    findings_text = "전체 취약점" if is_ko else "Total findings"
    severity_text = {
        "critical": "치명" if is_ko else "Critical",
        "high": "높음" if is_ko else "High",
        "medium": "중간" if is_ko else "Medium",
        "low": "낮음" if is_ko else "Low",
    }
    target_names = payload.get("scan", {}).get("path", "") if isinstance(payload.get("scan"), dict) else ""
    by_severity = summary.get("by_severity", {}) if isinstance(summary.get("by_severity"), dict) else {}
    cards = (
        ("total", findings_text, summary.get("displayed_finding_count", len(payload.get("findings_by_language", {}).get("en", ())))),
        ("critical", severity_text["critical"], by_severity.get("critical", 0)),
        ("high", severity_text["high"], by_severity.get("high", 0)),
        ("medium", severity_text["medium"], by_severity.get("medium", 0)),
        ("low", severity_text["low"], by_severity.get("low", 0)),
    )
    cards_html = "".join(
        f'<article class="koda-main-card koda-main-card--{key}"><span>{html.escape(str(label))}</span><strong>{html.escape(_format_main_count(value))}</strong></article>'
        for key, label, value in cards
    )
    generated_at = str(payload.get("generated_display", payload.get("generated_at", "")))
    analyzed_languages = summary.get("analyzed_languages", ())
    if not isinstance(analyzed_languages, (list, tuple)):
        analyzed_languages = ()
    analyzed_languages_text = ", ".join(str(item) for item in analyzed_languages if str(item).strip())
    critical_count = by_severity.get("critical", 0)
    high_count = by_severity.get("high", 0)
    if is_ko:
        detail_hint = "구성요소, 취약점 식별자와 조치 방법" if is_library else "파일 위치, 문제행 문맥과 수정 방법"
        priority = f"우선 조치: 치명 {_format_main_count(critical_count)}건 · 높음 {_format_main_count(high_count)}건. 상세 보고서에서 {detail_hint}을 확인하세요."
    else:
        detail_hint = "components, vulnerability identifiers, and remediation guidance" if is_library else "file locations, source context, and remediation guidance"
        priority = f"Priority action: {_format_main_count(critical_count)} Critical · {_format_main_count(high_count)} High. Use the detailed report for {detail_hint}."
    findings = _source_report_findings(payload, language)
    summary_heading = ("라이브러리 취약점 요약" if is_ko else "Library vulnerability summary") if is_library else ("소스 취약점 요약" if is_ko else "Source finding summary")
    summary_intro = ("구성요소·버전·취약점 식별자별 결과입니다." if is_ko else "Results by component, version, and vulnerability identifier.") if is_library else ("문맥 확인 결과와 추가 검토가 필요한 후보를 구분한 파일·행·규칙별 결과입니다." if is_ko else "Results by file, line, and rule, separating context-confirmed findings from review candidates.")
    table_headers = (
        ("심각도", "규칙", "위치", "발견 내용", "기준")
        if is_ko
        else ("Severity", "Rule", "Location", "Finding", "Standard")
    )
    grouped: dict[tuple[str, str, str], dict[str, object]] = {}
    for item in findings:
        key = (
            str(item.get("severity") or "info").lower(),
            str(item.get("rule_id") or "—"),
            str(item.get("verification_status") or "confirmed"),
        )
        group = grouped.setdefault(
            key,
            {"severity": key[0], "rule_id": key[1], "verification_status": key[2], "items": []},
        )
        group["items"].append(item)

    table_rows_parts: list[str] = []
    for group in grouped.values():
        group_items = group["items"]
        locations = list(dict.fromkeys(_source_location(item) for item in group_items))
        finding_texts = list(dict.fromkeys(str(item.get("title") or item.get("evidence") or "—") for item in group_items))
        standards = list(dict.fromkeys(_source_standard_text(payload, item, language) for item in group_items))
        severity = str(group["severity"])
        rule_id = str(group["rule_id"])
        verification_status = str(group["verification_status"])
        verification_label = _source_verification_label(verification_status, language)
        location_html = _source_collapsible_lines(locations, language)
        finding_html = (
            f'<span class="source-verification source-verification--{html.escape(verification_status)}">{html.escape(verification_label)}</span><br>'
            + "<br>".join(html.escape(value) for value in finding_texts)
        )
        standard_html = f'<span class="source-criteria">{html.escape(chr(10).join(standards))}</span>'
        searchable = " ".join((severity, rule_id, *locations, *finding_texts, *standards)).casefold()
        table_rows_parts.append(
            f'<tr data-source-group="true" data-severity="{html.escape(severity)}" data-finding-count="{len(group_items)}" data-search="{html.escape(searchable, quote=True)}">'
            f'<td><span class="source-severity source-severity--{html.escape(severity)}">{html.escape(_source_severity_label(severity, language))}</span></td>'
            f'<td><code>{html.escape(rule_id)}</code></td><td>{location_html}</td><td>{finding_html}</td><td>{standard_html}</td></tr>'
        )
    table_rows = "".join(table_rows_parts) or f'<tr><td colspan="5">{"탐지된 취약점이 없습니다." if is_ko else "No findings were detected."}</td></tr>'
    columns = (("severity", 120), ("rule", 220), ("location", 300), ("finding", 300), ("standard", 300))
    table_width = sum(width for _, width in columns)
    colgroup = "<colgroup>" + "".join(f'<col style="width:{width}px">' for _, width in columns) + "</colgroup>"
    resizable_headers = "".join(
        f'<th scope="col">{html.escape(header)}<span class="column-resizer" role="separator" aria-orientation="vertical" aria-label="열 너비 조절" title="열 너비 조절" tabindex="0" data-column-index="{index}"></span></th>'
        for index, header in enumerate(table_headers)
    )
    sw49_table = _source_sw49_table_markup(payload, language)
    return f'''<!doctype html><html lang="{html.escape(language, quote=True)}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><link rel="icon" href="__KODA_MARK__"><title>{html.escape(title)}</title><style>
:root{{color-scheme:light;--ink:#10233f;--muted:#60708a;--line:#dce4ee;--brand:#1368e8;--bg:#f4f7fb;--surface:#fff;--critical:#b42318;--high:#c64b09;--medium:#886100;--low:#246b49}}*{{box-sizing:border-box}}body{{margin:0;background:linear-gradient(145deg,#eef5ff,var(--bg) 45%);color:var(--ink);font:15px/1.55 Inter,Pretendard,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}}main{{max-width:1120px;margin:0 auto;padding:clamp(24px,6vw,72px) 24px}}.koda-main-brand{{display:flex;align-items:center;gap:12px;margin-bottom:26px;color:var(--muted);font-size:12px;font-weight:800;letter-spacing:.08em;text-transform:uppercase}}.koda-main-classification-badge{{display:inline-flex;align-items:center;min-height:38px;margin-left:auto;padding:7px 14px;border:2px solid #ef4444;border-radius:0;color:#b42318;background:none;font-size:13px;font-weight:900;letter-spacing:.06em;white-space:nowrap}}.koda-main-mark{{display:grid;place-items:center;width:42px;height:42px;border-radius:13px;color:#fff;background:linear-gradient(145deg,#1368e8,#0b3b89);font-weight:900;font-size:18px}}.koda-main-hero{{padding:34px;border-radius:24px;color:#fff;background:linear-gradient(125deg,#0b2853,#1676f3);box-shadow:0 18px 48px rgba(15,35,64,.15)}}.koda-main-hero p{{margin:0 0 10px;color:#b9d7ff;font-size:12px;font-weight:800;letter-spacing:.1em}}h1{{margin:0;font-size:clamp(30px,5vw,52px);line-height:1.05;letter-spacing:-.045em}}.koda-main-intro{{margin:18px 0 0;max-width:680px;color:#d9e8ff}}.koda-main-meta{{display:grid;gap:8px;margin-top:22px;color:#d9e8ff}}.koda-main-meta b{{color:#fff}}.koda-main-cards{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:18px 0}}.koda-main-card{{padding:18px;border:1px solid var(--line);border-radius:16px;background:var(--surface);box-shadow:0 8px 20px rgba(15,35,64,.05)}}.koda-main-card span{{display:block;color:var(--muted);font-size:12px;font-weight:750}}.koda-main-card--critical span{{color:var(--critical)}}.koda-main-card--high span{{color:var(--high)}}.koda-main-card--medium span{{color:var(--medium)}}.koda-main-card--low span{{color:var(--low)}}.koda-main-card strong{{display:block;margin-top:8px;color:var(--ink);font-size:30px;letter-spacing:-.04em}}.koda-main-note{{margin-top:18px;padding:18px;border:1px solid var(--line);border-radius:16px;background:#fff;color:var(--muted)}}.source-summary-panel{{overflow:hidden;margin-top:18px;border:1px solid var(--line);border-radius:18px;background:#fff;box-shadow:0 10px 28px rgba(15,35,64,.06)}}.source-summary-head{{padding:20px 22px 14px;border-bottom:1px solid var(--line)}}.source-summary-head h2{{margin:0;font-size:20px}}.source-summary-head p{{margin:5px 0 0;color:var(--muted)}}.source-summary-wrap{{overflow:auto}}.source-summary-table{{width:{table_width}px;min-width:100%;border-collapse:separate;border-spacing:0;table-layout:fixed}}.source-summary-table th{{position:relative;padding:11px 13px;background:#f6f8fb;color:#4a5b73;text-align:left;font-size:11px;letter-spacing:.04em}}.source-summary-table td{{padding:13px;border-top:1px solid #e7edf4;vertical-align:top;overflow-wrap:anywhere}}.source-summary-table th:not(:last-child),.source-summary-table td:not(:last-child){{border-right:1px solid #e7edf4}}.source-severity{{display:inline-flex;padding:4px 8px;border-radius:999px;font-size:11px;font-weight:800}}.source-severity--critical{{color:var(--critical);background:#fff0ee}}.source-severity--high{{color:var(--high);background:#fff4e8}}.source-severity--medium{{color:var(--medium);background:#fff8d8}}.source-severity--low,.source-severity--info{{color:var(--low);background:#ecfdf3}}code{{font:12px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;color:#0b3b89}}footer{{margin-top:24px;color:var(--muted);font-size:12px}}@media(max-width:820px){{.koda-main-cards{{grid-template-columns:repeat(3,1fr)}}.koda-main-hero{{padding:26px 22px}}}}@media(max-width:520px){{.koda-main-cards{{grid-template-columns:repeat(2,1fr)}}}}@media(max-width:360px){{.koda-main-cards{{grid-template-columns:1fr}}}}
main{{max-width:1560px;padding:28px}}.detail-cta{{display:flex;justify-content:flex-end;margin-top:18px}}.detail-cta a{{display:inline-flex;align-items:center;gap:10px;min-height:48px;padding:0 20px;border:1px solid #0b3b89;border-radius:13px;color:#fff;background:linear-gradient(135deg,#1368e8,#0b3b89);box-shadow:0 12px 24px rgba(19,104,232,.24);text-decoration:none;font-weight:850;transition:transform .16s ease,box-shadow .16s ease}}.detail-cta a:hover{{transform:translateY(-2px);box-shadow:0 16px 30px rgba(19,104,232,.3)}}.detail-cta a:focus-visible{{outline:3px solid #8ec5ff;outline-offset:3px}}
</style></head><body><main><div class="koda-main-brand"><span class="koda-main-mark">K</span><span>Korean On-Device Auditor</span><span class="koda-main-classification-badge" title="대외 비공개">대외 비공개</span></div><section class="koda-main-hero"><p>{html.escape(eyebrow)}</p><h1>{html.escape(title)}</h1><div class="koda-main-intro">{html.escape(intro)}</div><div class="koda-main-meta"><span><b>{html.escape(target_text)}</b> {html.escape(str(target_names)) or "—"}</span><span><b>{html.escape(languages_text)}</b> {html.escape(analyzed_languages_text) or "—"}</span><span><b>{html.escape(standard_text)}</b> {html.escape(standard_label)} · {html.escape(category_text)} {html.escape(category_label)}</span><span><b>{html.escape(generated_text)}</b> {html.escape(generated_at) or "—"}</span></div></section><section class="koda-main-cards">{cards_html}</section><div class="koda-main-note">{html.escape(priority)}</div><section class="source-summary-panel"><div class="source-summary-head"><h2>{html.escape(summary_heading)}</h2><p>{html.escape(summary_intro)}</p></div><div class="source-summary-wrap"><table class="source-summary-table" style="width:{table_width}px">{colgroup}<thead><tr>{resizable_headers}</tr></thead><tbody>{table_rows}</tbody></table></div></section>{sw49_table}<div class="detail-cta"><a href="{html.escape(detail_href, quote=True)}">상세 보고서 더보기 <span aria-hidden="true">→</span></a></div><footer>KODA · {html.escape(generated_at)}</footer></main></body></html>'''


def _source_report_findings(payload: dict[str, object], language: str) -> list[dict[str, object]]:
    localized = payload.get("findings_by_language")
    if not isinstance(localized, dict):
        return []
    values = localized.get(language) or localized.get("en") or localized.get("ko") or []
    return [item for item in values if isinstance(item, dict)] if isinstance(values, list) else []


def _source_severity_label(severity: str, language: str) -> str:
    key = severity.lower()
    labels = {"critical": "치명", "high": "높음", "medium": "중간", "low": "낮음", "info": "정보"}
    return labels.get(key, severity) if language == "ko" else key.capitalize()


def _source_verification_label(status: object, language: str) -> str:
    confirmed = str(status or "confirmed") == "confirmed"
    if language == "ko":
        return "문맥 확인" if confirmed else "검토 필요"
    return "Context confirmed" if confirmed else "Needs review"


def _source_location(item: dict[str, object]) -> str:
    path = str(item.get("path") or item.get("target") or "—")
    line = item.get("line")
    return f"{path}:{line}" if line not in (None, "", 0) else path


def _source_collapsible_lines(values: list[str], language: str) -> str:
    unique_values = list(dict.fromkeys(str(value) for value in values if str(value).strip())) or ["—"]
    hidden = unique_values[3:]
    items = "".join(
        f'<code class="source-collapse-item"{" hidden" if index >= 3 else ""}>{html.escape(value)}</code>'
        for index, value in enumerate(unique_values)
    )
    if not hidden:
        return f'<div class="source-location-list">{items}</div>'
    more = "더보기" if language == "ko" else "More"
    collapse = "접기" if language == "ko" else "Collapse"
    controls = (
        f'<div class="source-collapse-controls"><button type="button" class="source-collapse-toggle source-collapse-more" aria-expanded="false">{more} ({len(hidden)})</button>'
        f'<button type="button" class="source-collapse-toggle source-collapse-less" aria-expanded="true" hidden>{collapse}</button></div>'
    )
    return f'<div class="source-location-list">{items}{controls}</div>'


def _localized_mapping_value(value: object, language: str) -> str:
    if isinstance(value, dict):
        return str(value.get(language) or value.get("ko") or value.get("en") or "")
    return str(value or "")


def _standard_mapping_text(mapping: dict[str, object], language: str) -> str:
    """Human-readable standard reference, including official SW49 item and CWE."""
    standard_id = str(mapping.get("standard_id") or mapping.get("standard") or "")
    standard = _localized_mapping_value(
        mapping.get("standard_labels") or mapping.get("standard_label") or standard_id,
        language,
    )
    guide_id = str(mapping.get("guide_id") or "").strip()
    koda_id = str(mapping.get("official_id") or "").strip()
    title = _localized_mapping_value(
        mapping.get("control_title") or mapping.get("title"),
        language,
    )
    cwe_ids = mapping.get("cwe_ids")
    cwe = ", ".join(str(item) for item in cwe_ids) if isinstance(cwe_ids, (list, tuple)) else ""
    if guide_id or koda_id or title:
        item_id = f"{guide_id} ({koda_id})" if guide_id and koda_id else guide_id or koda_id
        item = " ".join(part for part in (item_id, title) if part)
        return "\n".join(part for part in (standard, item, cwe) if part)

    category = _localized_mapping_value(
        mapping.get("category_labels") or mapping.get("category_label") or mapping.get("category_id"),
        language,
    )
    return "\n".join(part for part in (standard, category) if part)


def _source_standard_text(payload: dict[str, object], item: dict[str, object], language: str) -> str:
    mappings = payload.get("rule_mappings")
    mapping = mappings.get(str(item.get("rule_id") or ""), []) if isinstance(mappings, dict) else []
    values = (mapping.get("mappings") or mapping.get("standards") or []) if isinstance(mapping, dict) else mapping
    if isinstance(values, list):
        scan = payload.get("scan") if isinstance(payload.get("scan"), dict) else {}
        selected_standard = str(scan.get("standard") or "")
        selected_category = str(scan.get("standard_category") or "")
        scoped_metadata = any(
            isinstance(value, dict) and bool(value.get("standard_id") or value.get("standard"))
            for value in values
        )
        selected = [
            value for value in values
            if isinstance(value, dict)
            and (not selected_standard or str(value.get("standard_id") or value.get("standard") or "") == selected_standard)
            and (not selected_category or selected_category == "all" or str(value.get("category_id") or value.get("category") or "") == selected_category)
        ]
        if selected_standard and scoped_metadata:
            values = selected
        labels = [
            _standard_mapping_text(value, language)
            for value in values
            if isinstance(value, dict)
        ]
        labels = list(dict.fromkeys(label for label in labels if label))
        if labels:
            return "\n\n".join(labels)
    scan = payload.get("scan") if isinstance(payload.get("scan"), dict) else {}
    standard_id = str(scan.get("standard") or "")
    category_id = str(scan.get("standard_category") or "")
    for standard in payload.get("standards", ()) if isinstance(payload.get("standards"), list) else ():
        if not isinstance(standard, dict) or str(standard.get("id") or "") != standard_id:
            continue
        standard_labels = standard.get("labels") if isinstance(standard.get("labels"), dict) else {}
        standard_label = str(standard_labels.get(language) or standard_labels.get("ko") or standard_labels.get("en") or standard_id)
        for category in standard.get("categories", ()) if isinstance(standard.get("categories"), list) else ():
            if not isinstance(category, dict) or str(category.get("id") or "") != category_id:
                continue
            category_labels = category.get("labels") if isinstance(category.get("labels"), dict) else {}
            category_label = str(category_labels.get(language) or category_labels.get("ko") or category_labels.get("en") or category_id)
            return f"{standard_label}\n{category_label}"
        return standard_label
    return str(item.get("category") or item.get("rule_id") or "—")


def _source_main_filter_markup(payload: dict[str, object], language: str) -> str:
    findings = _source_report_findings(payload, language)
    locations = sorted({_source_location(item).rsplit(":", 1)[0] for item in findings})
    standards = sorted({_source_standard_text(payload, item, language) for item in findings})
    def options(values: list[str]) -> str:
        return "".join(
            f'<option value="{html.escape(value, quote=True)}">{html.escape(value)}</option>'
            for value in values
            if value
        )

    by_severity: dict[str, list[str]] = {severity: [] for severity in ("critical", "high", "medium", "low", "info")}
    for item in findings:
        by_severity.setdefault(str(item.get("severity") or "info").lower(), []).append(_source_location(item))
    severity_labels = {"critical": "치명", "high": "높음", "medium": "중간", "low": "낮음", "info": "정보"}
    severity_cards = "".join(
        f'<article class="source-severity-card"><strong>{severity_labels.get(severity, severity)}</strong><b>{len(values):,}건</b><details class="source-severity-details"><summary>상세 경로 보기</summary><div class="source-severity-locations">{html.escape(" · ".join(dict.fromkeys(values)) or "위치 없음")}</div></details></article>'
        for severity, values in by_severity.items()
    )
    return (
        '<section class="source-main-filters" aria-label="상세정보 필터">'
        '<label>상세정보 검색<input id="source-main-query" type="search" placeholder="규칙, 위치, 발견 내용 검색"></label>'
        '<label>심각도<select id="source-main-severity"><option value="">전체 심각도</option><option value="critical">치명</option><option value="high">높음</option><option value="medium">중간</option><option value="low">낮음</option><option value="info">정보</option></select></label>'
        f'<label>위치<select id="source-main-location"><option value="">전체 위치</option>{options(locations)}</select></label>'
        f'<label>점검 기준<select id="source-main-standard"><option value="">전체 기준</option>{options(standards)}</select></label>'
        f'<span id="source-main-filter-count" class="source-main-filter-count" aria-live="polite">전체 {len(findings):,}건</span></section>'
        '<section class="source-severity-panel"><h2>심각도별 위치</h2><p>심각도별 발견 개수와 해당 위치를 한 번에 확인합니다.</p>'
        f'<div class="source-severity-grid">{severity_cards}</div></section>'
    )


def _render_html_detail(payload: dict[str, object], language: str) -> str:
    is_ko = language == "ko"
    findings = _source_report_findings(payload, language)
    scan = payload.get("scan") if isinstance(payload.get("scan"), dict) else {}
    is_library = scan.get("kind") == "library"
    title = ("라이브러리 취약점 상세" if is_ko else "Library Vulnerability Detail") if is_library else ("소스코드 취약점 상세" if is_ko else "Source Code Vulnerability Detail")
    report_context = "KODA · LIBRARY VULNERABILITY" if is_library else "KODA · STATIC ANALYSIS"
    problem = "문제 설명" if is_ko else "Problem description"
    evidence_label = "탐지 근거" if is_ko else "Evidence"
    remediation = "조치 방법" if is_ko else "Remediation"
    context_label = ("구성요소 근거" if is_ko else "Component evidence") if is_library else ("소스 문맥" if is_ko else "Source context")
    unavailable = ("추가 구성요소 근거가 없습니다." if is_ko else "No additional component evidence is available.") if is_library else ("소스 문맥을 표시할 수 없습니다." if is_ko else "Source context is unavailable for this finding.")
    all_locations = "전체 위치" if is_ko else "All locations"
    cards: list[str] = []
    location_options = sorted({_source_location(item).rsplit(":", 1)[0] for item in findings})
    for index, item in enumerate(findings, 1):
        severity = str(item.get("severity") or "info").lower()
        location = _source_location(item)
        source_context = item.get("source_context")
        context_rows: list[str] = []
        context_values = source_context.get("lines", []) if isinstance(source_context, dict) else source_context
        if isinstance(context_values, list):
            for row in context_values:
                if not isinstance(row, dict):
                    continue
                number = row.get("number") or row.get("line") or row.get("line_number") or ""
                content = row.get("text") or row.get("content") or ""
                focus = bool(row.get("is_focus") or row.get("focus"))
                redaction_marker = "<!-- <redacted sensitive source line> -->" if row.get("redacted") else ""
                context_rows.append(f'{redaction_marker}<div class="source-code-line{" source-code-line--focus" if focus else ""}"><span>{html.escape(str(number))}</span><code>{html.escape(str(content))}</code></div>')
        if context_rows:
            context_html = "".join(context_rows)
        elif str(item.get("rule_id") or "").startswith("secret."):
            context_html = '<!-- <redacted sensitive source line> --><p class="unavailable">&lt;redacted sensitive source line&gt;</p>'
        else:
            context_html = f'<p class="unavailable">{html.escape(unavailable)}</p>'
        search = " ".join(str(item.get(key) or "") for key in ("title", "rule_id", "path", "evidence", "description")).lower()
        cards.append(
            f'<article class="finding" data-severity="{html.escape(severity)}" data-location="{html.escape(location.rsplit(":", 1)[0], quote=True)}" data-search="{html.escape(search, quote=True)}">'
            f'<header><div><span class="source-severity source-severity--{html.escape(severity)}">{html.escape(_source_severity_label(severity, language))}</span> <code>{html.escape(str(item.get("rule_id") or ""))}</code> <span class="source-verification source-verification--{html.escape(str(item.get("verification_status") or "confirmed"))}">{html.escape(_source_verification_label(item.get("verification_status"), language))}</span></div><strong>#{index}</strong></header>'
            f'<h2>{html.escape(str(item.get("title") or item.get("evidence") or "—"))}</h2><p class="location"><code>{html.escape(location)}</code></p>'
            f'<section><h3>{html.escape(problem)}</h3><p>{html.escape(str(item.get("description") or item.get("evidence") or "—"))}</p></section>'
            f'<section><h3>{html.escape(evidence_label)}</h3><pre>{html.escape(str(item.get("evidence") or "—"))}</pre></section>'
            f'<section><h3>{html.escape(context_label)}</h3><div class="source_context source-context">{context_html}</div></section>'
            f'<section><h3>{html.escape(remediation)}</h3><p>{html.escape(str(item.get("recommendation") or "—"))}</p><p class="standards"><strong>점검 기준</strong><br>{html.escape(_source_standard_text(payload, item, language))}</p></section></article>'
        )
    empty = "탐지된 취약점이 없습니다." if is_ko else "No findings were detected."
    cards_html = "".join(cards) or f'<p class="empty">{empty}</p>'
    options = "".join(f'<option value="{html.escape(value, quote=True)}">{html.escape(value)}</option>' for value in location_options)
    return f'''<!doctype html><html lang="{html.escape(language, quote=True)}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="data:,"><title>{html.escape(title)}</title><style>
main{{max-width:1560px!important;padding:28px!important}}.language-buttons{{display:none!important}}
:root{{--ink:#10233f;--muted:#60708a;--line:#dce4ee;--brand:#1368e8;--critical:#b42318;--high:#c64b09;--medium:#886100;--low:#246b49}}*{{box-sizing:border-box}}body{{margin:0;background:#f4f7fb;color:var(--ink);font:15px/1.6 Inter,Pretendard,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}}main{{max-width:1000px;margin:auto;padding:32px 22px 64px}}.report-head{{display:flex;align-items:center;gap:12px;margin-bottom:20px}}.report-head h1{{margin:0;font-size:clamp(28px,5vw,46px)}}.external-classification-badge{{margin-left:auto;padding:7px 14px;border:2px solid #ef4444;border-radius: 0;color:#b42318;background: none;font-weight:900}}.toolbar{{display:grid;grid-template-columns:1fr 170px 220px auto;gap:10px;margin:18px 0;padding:14px;border:1px solid var(--line);border-radius:14px;background:#fff}}input,select{{min-height:40px;border:1px solid #cbd6e5;border-radius:9px;padding:0 11px;background:#fff}}.finding{{margin:16px 0;padding:24px;border:1px solid var(--line);border-radius:18px;background:#fff;box-shadow:0 8px 24px rgba(15,35,64,.05)}}.finding[hidden]{{display:none}}.finding header{{display:flex;justify-content:space-between;gap:14px}}.finding h2{{margin:14px 0 4px;font-size:22px}}.finding h3{{margin:18px 0 6px;font-size:14px}}.location,.unavailable,.standards{{color:var(--muted)}}.standards{{white-space:pre-line}}.source-severity{{display:inline-flex;padding:4px 8px;border-radius:999px;font-size:11px;font-weight:800}}.source-severity--critical{{color:var(--critical);background:#fff0ee}}.source-severity--high{{color:var(--high);background:#fff4e8}}.source-severity--medium{{color:var(--medium);background:#fff8d8}}.source-severity--low,.source-severity--info{{color:var(--low);background:#ecfdf3}}pre,.source-context{{overflow:auto;padding:14px;border-radius:10px;background:#0d1b2e;color:#dce8f8}}pre{{white-space:pre-wrap}}.source-code-line{{display:grid;grid-template-columns:48px 1fr;gap:12px;padding:2px 8px}}.source-code-line span{{color:#7890ad;text-align:right}}.source-code-line code{{color:inherit;white-space:pre}}.source-code-line--focus{{background:#46350e;outline:1px solid #d6a514}}@media(max-width:760px){{.toolbar{{grid-template-columns:1fr}}.report-head{{align-items:flex-start;flex-wrap:wrap}}.external-classification-badge{{margin-left:0}}}}
</style></head><body><main data-standard="{html.escape(str(scan.get('standard') or DEFAULT_STANDARD), quote=True)}"><header class="report-head"><div><small>{report_context} · {html.escape(str(scan.get('standard') or DEFAULT_STANDARD))}</small><h1>{html.escape(title)}</h1></div><span class="external-classification-badge">대외 비공개</span><div class="language-buttons"><button id="lang-ko" type="button">한국어</button><button id="lang-en" type="button">English</button></div></header><div class="toolbar"><input id="query" type="search" placeholder="{'검색' if is_ko else 'Search findings'}"><select id="severity"><option value="">{'전체 심각도' if is_ko else 'All severities'}</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="info">Info</option></select><select id="location"><option value="">{html.escape(all_locations)}</option>{options}</select></div><p><span id="visibleCount">{len(findings)}</span> / {len(findings)}</p><section id="findings">{cards_html}</section></main><script>(function(){{const q=document.getElementById('query'),s=document.getElementById('severity'),l=document.getElementById('location'),c=document.getElementById('visibleCount');function filter(){{let visible=0;document.querySelectorAll('.finding').forEach(card=>{{const hidden=(q.value&&!card.dataset.search.includes(q.value.toLowerCase()))||(s.value&&card.dataset.severity!==s.value)||(l.value&&card.dataset.location!==l.value);card.hidden=hidden;if(!hidden)visible++;}});c.textContent=visible;}}[q,s,l].forEach(control=>{{control.addEventListener('input',filter);control.addEventListener('change',filter);}});}})();</script></body></html>'''


def _format_main_count(value: object) -> str:
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return f"{value:,}"
    return str(value)


def render_source_html_pair(payload: dict[str, object], detail_href: str = "report-detail.html") -> tuple[str, str]:
    kind = "source"
    # File reports are Korean-only for now. The summary links to the sibling
    # detail artifact, while the detail page remains independently openable.
    report_language = "ko"
    main_html = _render_html_main(payload, report_language, detail_href)
    report_mode = "LIBRARY VULNERABILITY REPORT" if kind == "library" else "STATIC ANALYSIS REPORT"
    main_html = main_html.replace(
        '<section class="source-summary-panel">',
        f'{_source_main_filter_markup(payload, report_language)}<section class="source-summary-panel">',
        1,
    )
    main_html = main_html.replace('</style>', f'{_SOURCE_MAIN_EXTRA_CSS}</style>', 1)
    main_html = main_html.replace('</style>', '.koda-main-mark svg{width:24px;height:24px}</style>', 1)
    main_html = main_html.replace('</body>', f'{_SOURCE_MAIN_FILTER_SCRIPT}</body>', 1)
    main_html = main_html.replace(
        'class="koda-main-classification-badge"',
        'class="koda-main-classification-badge" style="order:2"',
    )
    main_html = main_html.replace(
        '<main><div class="koda-main-brand"><span class="koda-main-mark">K</span><span>Korean On-Device Auditor</span>',
        '<main><header class="report-brand"><div class="brand"><span class="koda-main-mark">K</span><span class="brand-copy"><strong>KODA</strong><span>Korean On-Device Auditor</span></span></div><div class="report-header-actions">',
        1,
    ).replace(
        '</div><section class="koda-main-hero">',
        f'<span class="report-mode">{report_mode}</span></div></header><section class="koda-main-hero">',
        1,
    )
    detail_html = _render_html_detail(payload, report_language).replace(
        "</style>",
        f"{_SOURCE_DETAIL_EXTRA_CSS}</style>",
        1,
    ).replace(
        '<div class="language-buttons"><button id="lang-ko" type="button">한국어</button>'
        '<button id="lang-en" type="button">English</button></div>',
        "",
    )
    detail_html = re.sub(
        r'<header class="report-head"><div><small>(.*?)</small><h1>(.*?)</h1></div><span class="external-classification-badge">대외 비공개</span></header>',
        rf'<header class="report-brand"><div class="brand"><span class="source-detail-mark" aria-hidden="true">K</span><span class="brand-copy"><strong>KODA</strong><span>Korean On-Device Auditor</span></span></div><div class="report-header-actions"><span class="report-mode">{report_mode}</span><span class="external-classification-badge">대외 비공개</span></div></header><div class="report-head-title"><small>\1</small><h1>\2</h1></div>',
        detail_html,
        count=1,
        flags=re.DOTALL,
    )
    for value, label in (
        ("critical", "치명"),
        ("high", "높음"),
        ("medium", "중간"),
        ("low", "낮음"),
        ("info", "정보"),
    ):
        detail_html = detail_html.replace(
            f'<option value="{value}">{value.capitalize() if value != "info" else "Info"}</option>',
            f'<option value="{value}">{label}</option>',
        )
    main_html = main_html.replace(
        '<span class="koda-main-mark">K</span>',
        f'<span class="koda-main-mark" aria-hidden="true">{_KODA_LOGO_SVG}</span>',
    )
    detail_html = detail_html.replace(
        '<span class="source-detail-mark" aria-hidden="true">K</span>',
        f'<span class="source-detail-mark" aria-hidden="true">{_KODA_LOGO_SVG}</span>',
    )
    detail_html = detail_html.replace("</style>", ".source-detail-mark svg{width:24px;height:24px}</style>", 1)
    return main_html, detail_html
