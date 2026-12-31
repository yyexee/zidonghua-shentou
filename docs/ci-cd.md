# Use 自动化渗透 in CI

## Start with an authorized test environment

Use a staging application or test fixture you control. Configure the model,
target credentials and first-run consent for that environment. Store secrets in
your CI provider's secret store, not in the workflow file.

## Gate on verified findings

```sh
ptai start https://your-authorized-target.example --ci --fail-on verified --no-sync
```

The gate fails on findings that passed verification. It is not a complete
security assessment of the application.

| Exit code | Meaning with `--fail-on verified` or `high` |
|---|---|
| 0 | The scan ran and nothing matched the gate |
| 1 | A finding matched the gate |
| 2 | The scan was refused: wrong option, target out of scope, unreadable config file, failed login |
| 3, 4 | No model provider is configured, or it does not work |
| 5 | Nothing matched, but the scan was stopped early or a testing phase failed |

Exit code 5 is not a pass: part of the target was not tested. The JSON line says
why in `incomplete` and `phase_errors`, and `ptai resume YOUR_ENGAGEMENT_ID` runs
the failed phases again. With `--fail-on never` (the default) both 1 and 5 become 0.

Other commands have no finding gate, apart from `ptai ci report`:

| Command | Exit codes |
|---|---|
| `ptai resume`, `ptai retest`, `ptai live` | 0 finished, 1 engagement not found, 2 refused, 5 not everything was tested |
| `ptai playbook run --execute` | 0 it ran to its end and at least one tool ran, 1 the playbook cannot be used, 2 refused, 5 no tool ran, or the target made it stop early |
| `ptai chain` | 0 every scan finished, 1 at least one did not, 2 refused |
| `ptai setup --tier`, `--per-tool`, `--wizard` | 0 all installed or already there, 1 a tool could not be installed |
| `ptai ci report` | 0 clean, 1 a finding at or above `--fail-on` (`critical`, `high`, `medium`, `low` or `info`), 2 wrong option or engagement not found, 5 no such finding, but the scan did not test everything |

ptai stores no cookies, headers or passwords. A resume or retest of a scan that
had a login therefore runs without it, says so and exits 5: what is behind the
login was not tested again. Use `ptai start` with the same login instead.

The first scan on a machine asks you to accept the Acceptable Use Policy. A job
cannot answer, so set `PENTEST_AI_AUP_ACCEPTED=1` there; without it every command
that sends requests to a target stops with exit code 2. Commands that only read stored
results, such as `list`, `findings`, `report` and `diff`, never ask.

A scan with `--login-url` or `--auth-profile` does not verify its findings, so it
refuses `--fail-on verified`. Use `--fail-on high` there. If an auth profile is
active for the target, `ptai start` logs in with it; `--auth-profile none` turns
that off.

To use the deterministic path, add `--no-llm`. This changes how the investigation
runs; it does not mean every optional scanner is installed automatically.

## Export SARIF

Use the engagement ID from the completed run:

```sh
ptai export YOUR_ENGAGEMENT_ID --sarif pentest.sarif
```

This exports verified findings. `--sarif` belongs to `ptai export`; it is not a
`ptai start` option. Arrange your workflow to retain the engagement ID and run
the export even when the finding gate fails, if you want evidence for failed
builds.

Upload the resulting file using your CI provider's SARIF integration. Check the
provider's repository permissions and product requirements before enabling code
scanning.

## Keep reports and artifacts

```sh
ptai report YOUR_ENGAGEMENT_ID --format html
```

The CLI reports the output location. Retain evidence according to your team's
data handling policy. Do not upload private target data to public build logs or
unrestricted artifacts.

[CLI reporting implementation](https://github.com/yyexee/zidonghua-shentou/blob/main/cli/main.py)
