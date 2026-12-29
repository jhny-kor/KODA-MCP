#!/usr/bin/env bash
# The caller provides a fresh Python 3.12 environment with the locked runtime.
set -euo pipefail
umask 077
case "$KODA_FORMAT" in
    text) extension=txt ;;
    markdown) extension=md ;;
    html|sarif|json) extension="$KODA_FORMAT" ;;
    *) echo "::error::Unsupported KODA report format." >&2; exit 2 ;;
esac

reports="$(mktemp -d "$RUNNER_TEMP/koda-reports.XXXXXXXX")"
report="$reports/koda.$extension"
summary="$reports/koda.md"
args=(scan .)
if [[ -n "$KODA_BASE" ]]; then
    args=(compare "--base=$KODA_BASE")
fi
if [[ "$report" != "$summary" ]]; then
    args+=(--markdown-output "$summary")
fi

# Only import from the installed action and its environment, never the checked-out project.
cd "$GITHUB_WORKSPACE"
export PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1 PYTHONPATH="$GITHUB_ACTION_PATH/src"
status=0
"$1" -P -m koda_mcp.cli "${args[@]}" --standard="$KODA_STANDARD" --format="$KODA_FORMAT" \
    --max-findings="$KODA_MAX_FINDINGS" --fail-on="$KODA_FAIL_ON" --output "$report" || status=$?

if [[ -s "$summary" ]]; then
    cat "$summary" >> "$GITHUB_STEP_SUMMARY"
fi
if [[ -s "$report" ]]; then
    printf 'report-path=%s\n' "$report" >> "$GITHUB_OUTPUT"
else
    echo "::error::KODA could not generate a report. Check the inputs and the fetched Git history." >&2
    exit 2
fi
exit "$status"
