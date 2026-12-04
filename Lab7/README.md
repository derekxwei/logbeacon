# LogBeacon

LogBeacon is a command-line tool for preliminary security log triage. It sends log entries to an OpenAI-compatible model, records a label, severity, and reason for each entry, and can request a detection rule from suspicious findings. Model results and generated rules require analyst review before operational use.

## Requirements

Python 3.9 or newer, the packages in `requirements.txt`, and access to an authorized OpenAI-compatible model endpoint. The offline tests need no endpoint or API key.

Supply an authorized text log as the CLI input. The `ssh_auth_log.txt` used for the documented demonstration is kept out of the public repository.

## Setup and run

```powershell
python -m pip install -r requirements.txt
$env:QWEN_BASE_URL = "https://your-authorized-endpoint/v1"
$env:QWEN_API_KEY = "your-private-key"
python logtriage.py --help
python logtriage.py --input ssh_auth_log.txt --limit 25 --output results.csv --json results.json --rule sigma --rule-out rule.yml
```

Set the variables in your current terminal. Never paste a real key into a repository file, screenshot, or screen recording. `--max-workers` accepts 1 through 4 to limit concurrent requests to the model endpoint.

## Verify

```powershell
python -m pytest -q
semgrep scan --config auto logtriage.py
```

The tests use a fake model and need no server. The GitHub Actions workflow runs the offline tests and a Semgrep scan. Review findings before presenting a green run as evidence.

## Included evidence and limits

The command-line run on December 2, 2026 used a GPUStack endpoint, explicitly selected `qwen3-coder-next`, and assessed 25 entries from `ssh_auth_log.txt`. It classified 16 BENIGN, 8 SUSPICIOUS, and 1 MALICIOUS. It wrote `triage_results.csv`, `triage_results.json`, and `detection_rule.yml`. The public `analysis_summary.json` contains the verified aggregate counts. The per-entry CSV and JSON are retained locally because they contain raw log details. The example Sigma rule is experimental and needs validation against the log schema and target backend. A prompt guard marks logs as untrusted data, but it does not prove resistance to prompt injection; the documented injection trial classified the injection as SUSPICIOUS in both guarded and unguarded paths.

## License

MIT. See `LICENSE`.
