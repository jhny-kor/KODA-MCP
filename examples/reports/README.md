# Sample review

[Switch between the two snapshots](https://jhny-kor.github.io/KODA-MCP/) or open [the comparison and evidence](https://jhny-kor.github.io/KODA-MCP/report-detail.html).

For an offline copy, keep [report.html](../../site/report.html) and [report-detail.html](../../site/report-detail.html) in the same directory. These are outputs from the shared MCP HTML renderer. The CLI produces a compact single-file report.

To refresh the example from a checkout with the package installed, run `python scripts/render_example.py`. It checks two fixed strings and writes only those two HTML files. It does not load a Flask application or read files from your project.
