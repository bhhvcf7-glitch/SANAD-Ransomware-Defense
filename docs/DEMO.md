# Graduation demonstration | سند

## 15-minute defense

| Minutes | Story |
| ---: | --- |
| 0–2 | Explain ransomware's availability impact and why file-event velocity alone is insufficient. |
| 2–4 | Show office activity, then bulk backup; explain why an elevated signal is not a confirmed attack. |
| 4–7 | Select incident replay, inspect risk, contributions and source, pause the lab, show decay, then export evidence. |
| 7–10 | Architecture: sensor, bounded event stream, explainable model, API, UI; describe the separate controlled WinAPI lab. |
| 10–13 | Reproduce benchmark results and demonstrate tests; state limitations and what would be required for deployment. |
| 13–15 | Answer evaluators and describe the evaluation roadmap. |

## Expected questions

- **Why not rely on file modification rate alone?** Bulk backup and normal migration can change many files. Combining correlated signals with interpretable contributions supports review; it does not prove malicious intent.
- **How is the response safe?** The dashboard stops synthetic events only. The Windows lab owns the inert worker it suspends. Real process containment is deliberately not enabled without attribution and a reviewed authorization mechanism.
- **Is the system AI?** The MVP is quantitative heuristic detection, not a trained model. A future comparison can evaluate statistical or ML approaches on representative labeled traces.
- **How do you know it works?** Repeatable unit and API tests plus three synthetic scenario results; no claimed real-world detection rate. Evaluation of sensor fidelity and field traces is future work.
- **Can it be commercialized?** Potentially, but only after process attribution, independent security review, enterprise data handling and integration, validation and deployment engineering.

## 12-week plan for three people

| Weeks | Analyst/UI | Technical lead | QA/research |
| --- | --- | --- | --- |
| 1–2 | User needs, workflow, threat model | Reproduce MVP and baseline | Define trace protocol, reproducible test cases |
| 3–5 | Review evidence dashboard | Improve sensor fidelity and error telemetry | Benign workload sessions and synthetic labels |
| 6–8 | Usability sessions | Investigate read-only process attribution | Holdout split and baseline comparison |
| 9–10 | Incident report design | Harden local service and versioned schema | Latency, resource use, false alerts, Windows build |
| 11–12 | Prepare defense narrative | Demo stabilization and integration | Verify claims, report, rehearsal and regression |
