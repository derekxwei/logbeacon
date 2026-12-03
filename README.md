# LogBeacon

LogBeacon is a Python tool for preliminary security log triage. Its command-line version sends log entries to an authorized OpenAI-compatible model, records a label, severity, and reason for each entry, and can draft a Sigma detection rule from suspicious findings. Model classifications and generated rules require analyst review.

## Start with the command-line tool

The [CLI implementation](Lab7/logtriage.py) has [setup and usage instructions](Lab7/README.md), an [illustrated run](Lab7/DEMO.md), and offline tests. It accepts a text log and writes CSV and JSON results. The example [Sigma rule](Lab7/detection_rule.yml) is experimental.

```powershell
cd Lab7
python -m pip install -r requirements.txt
python -m pytest -q
python logtriage.py --help
```

A model endpoint and API key are needed for a live run; the tests do not need either. Use an endpoint and logs you are authorized to access. Keep keys and raw security logs out of the repository.

## Evidence and limitations

The documented December 2, 2026 run assessed 25 SSH authentication log entries: 16 BENIGN, 8 SUSPICIOUS, and 1 MALICIOUS. The [aggregate summary](Lab7/analysis_summary.json) and [screenshots](Lab7/DEMO.md) are public; per-entry results remain private because they contain log details. The offline suite reported seven passing tests, and the recorded Semgrep OSS scan reported zero findings under the rules used. These checks do not establish detection accuracy or prompt-injection resistance. Validate labels against source events and test generated rules against the target log schema before operational use.

## Earlier notebook prototypes

- [Windows Security event sampler](LogBeacon.ipynb): samples one event from each of up to 20 event IDs and asks a Qwen Coder endpoint for a triage label. Its [sanitized assessment](assessment.md) describes the recorded run.
- [Structured log triage notebook](Lab6/LogBeacon_Lab6.ipynb): processes up to 200 text entries, records JSON labels, and requests a Sigma rule. Its [recorded aggregate results](Lab6/results_summary.json) cover 200 entries; a single injection trial was labeled SUSPICIOUS under both prompts.

The project began as ISC-2083 coursework and was developed into this CLI portfolio artifact. The notebooks and `Lab7/` directory retain their original names so existing links and evidence remain traceable.

## Security and license

Treat model output and log content as untrusted. Do not commit API keys, raw logs, or notebook outputs containing private event details. MIT licensed; see [LICENSE](LICENSE).
