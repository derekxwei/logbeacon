# LogBeacon demonstration

Demonstration: the assignment accepts clear screenshots instead of a 2 to 3 minute recording. The screenshots below show the live CLI run and its checks. The API key is not shown.

LogBeacon classifies SSH authentication log entries, saves structured results, and drafts a Sigma rule for analyst review. A useful next improvement is validating generated rules against a known log schema and test events.

## Screenshot demo

1. [CLI options](evidence/01_cli_help.jpg)
2. [Live Qwen Coder run and label summary](evidence/02_live_run.jpg): 16 BENIGN, 8 SUSPICIOUS, 1 MALICIOUS across 25 entries.
3. [Generated Sigma rule](evidence/03_generated_rule.jpg): review and test before deployment.
4. [Offline tests](evidence/04_pytest.jpg): seven passed.
5. [Semgrep scan](evidence/05_semgrep_scan.jpg): zero findings under the free Semgrep OSS rules used here.

The next improvement is to test generated rules against representative log events and a target SIEM's field mapping.
