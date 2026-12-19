# Offline routing experiment

From the backend directory, install the CPU training dependency once with
`.venv/bin/python -m pip install -r requirements-drl.txt`. Run
`.venv/bin/python drl_routing.py` to train, save `routing_dqn.pt` and print the
comparison. Use `--evaluate-only` to replay the evaluation from the saved weights.
Use a different `--checkpoint` path to retain multiple training runs.

The experiment uses 1,024 synthetic 32-alert episodes of fixed logged transitions
and 128 independently seeded test episodes from the same generator. No Wazuh
connection, Ollama call or operational routing change is involved. A four-action
Double DQN estimates discounted return (discount 0.90) from severity, recent host
activity, their missingness indicators and simulated queue depth. The baseline
uses the existing rules-v1 decision function. Each policy starts each test episode
with an empty queue and processes the same arrivals with its own resulting backlog.

## How to interpret the report

The simulator draws a hidden required route for each alert, then generates noisy
severity and activity observations conditional on that route. Hidden urgency
is used only to calculate simulated outcomes. Routes are ordered from archive (0)
to human review (3), with assumed work costs of 0, 1, 2 and 4 units. One work unit
drains per arrival and backlog is capped at 12. Immediate reward is the negative
sum of effort (0.35 per work unit), backlog (0.12 per remaining unit) and an
under-routing penalty of (1 + 0.5 × urgency) per missed tier. These weights and
the synthetic case mix are experiment assumptions.

Higher mean reward is better under these assumptions. Inspect under-routing,
critical under-routing and total work together. In the route matrix, rows are
rules-v1 choices and columns are DQN choices. The saved PowerShell alert is a
separate inference check with an empty simulated queue and no other host history.
Agreement on that alert cannot establish its correct route. Operational evaluation
requires analyst-reviewed cases and measured investigation costs.
