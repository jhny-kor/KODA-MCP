# KODA 보고서 예제

[수정 전후 비교하기](https://jhny-kor.github.io/KODA-MCP/#ko) · [상세 보고서 열기](https://jhny-kor.github.io/KODA-MCP/report-detail.html) · [한국어 GIF](review-ko.gif)

예제는 Flask의 `app.py` 4번째 줄에서 `debug=True`를 `debug=False`로 바꾼 두 문자열을 비교합니다. 수정 전에는 `config.debug-enabled`가 한 건 표시되고, 수정 후에는 같은 규칙이 다시 검출되지 않습니다. 이 결과만으로 애플리케이션 전체의 안전성을 판단할 수는 없습니다.

오프라인에서는 MCP가 생성한 [report.html](../../site/report.html)과 [report-detail.html](../../site/report-detail.html)을 같은 폴더에 저장하고 `report.html`을 여세요. CLI의 `--format html`은 요약과 상세 내용을 파일 하나에 담습니다.

예제를 다시 만들려면 KODA를 설치한 Python 환경에서 저장소 루트로 이동해 `python scripts/render_example.py`를 실행하세요. [생성 스크립트](../../scripts/render_example.py)는 고정된 예제 문자열만 검사하고 `site/`의 두 HTML 파일을 덮어씁니다. Flask 앱을 실행하거나 사용자 프로젝트를 읽지 않습니다.

## Sample review

[Compare the two snapshots](https://jhny-kor.github.io/KODA-MCP/) · [Open the detailed report](https://jhny-kor.github.io/KODA-MCP/report-detail.html) · [English GIF](review-en.gif)

This example changes `debug=True` to `debug=False` on line 4 of a synthetic Flask file. The second scan no longer detects `config.debug-enabled`. This result covers only the supplied code.

To view the MCP report offline, save [report.html](../../site/report.html) and [report-detail.html](../../site/report-detail.html) together and open `report.html`. The CLI exports a single HTML file.

To regenerate the two HTML files in `site/`, run `python scripts/render_example.py` from a checkout with KODA installed. The script checks fixed strings without running Flask or reading a user project.
