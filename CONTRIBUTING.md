# Contributing to Agent Exposure Check

For a bug report, include the tool version, Python version, rule ID, and what you expected to see. Use a synthetic example and omit target lists, response bodies, and customer details. Report security issues [privately](SECURITY.md).

## Proposing a change

Keep each pull request focused on one behavior. Use Python 3.11 or later and the standard library. Keep checks read-only and scoped to the hosts the operator lists. Leave out credential tests, tool execution, telemetry, and update checks.

For a rule change, explain what the finding establishes and where it can be misleading. Include a local fixture that should trigger the rule and a clean case that should stay quiet.

## Checking the change

Run the suite from the repository root.

```sh
python3 -m unittest discover -s tests -v
```

The tests use a local fixture server. Include the result and any relevant platform differences in your pull request.
