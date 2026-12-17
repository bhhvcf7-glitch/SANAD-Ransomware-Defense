# Research design | SANAD

## Research question

Can a bounded, explainable combination of filesystem metadata signals distinguish ransomware-like bulk changes from routine and high-volume benign activity in a reproducible local lab?

## Method

At analysis time t, include events with timestamps in (t−5,t]. Group events by `(source, actor)`; a directory observer uses `unattributed-directory` and never asserts a PID. Let N be event count, U unique paths, f the fraction of rename/remove events, and C the Boolean indicator for non-create activity on the designated decoy path. Contributions are:

- Velocity: 40 × min((N/5)/12, 1)
- Path diversity: 30 × min(U/25, 1)
- Rename/removal mix: 15 × f × min(U/5, 1)
- Decoy change: 15 × C

Score = rounded sum (0–100). Normal: 0–44, elevated: 45–74, critical: 75–100. These fixed heuristic weights and thresholds are design hypotheses, not fitted probabilities or validated optimal thresholds. Contributions are complementary evidence families, not statistically independent observations. A decoy change alone is not proof of an attack. Both backup and legitimate migrations can trigger elevated/critical alerts.

## Threat model and boundaries

- Protect goals: availability and recoverability of local documents, actionable evidence for an operator.
- Observe metadata changes only within a selected root. Directory snapshot polling misses transient changes, rapid overwrite cycles, and certain inaccessible paths. Rename inference requires stable unique file IDs and can misclassify identity reuse.
- Inputs may be noisy, duplicated or incomplete; incomplete scans are discarded. Event storage and lab UI history are bounded. Real paths are withheld in reports; an operator can independently investigate on the endpoint.
- Detector does not attribute real file activity to a process. Do not claim it isolates real malicious processes. Native lab demonstrates suspension of a self-owned inert primary thread only.
- No automatic system policy changes, process termination against external processes, network isolation, encryption, credential collection or malware execution.
- The API is a local demonstration service; other programs running as the same user may access it. It is not multi-tenant auth or an enterprise remote management service.

## Evaluation plan

1. Reproduce synthetic scenario results with `python app.py --benchmark`; this measures conformance, not real-world detection efficacy.
2. Construct authorized test traces for ordinary office workloads, bulk copy/backup, software install, sync and other benign activities; record event counts and timing without document contents.
3. Create labeled synthetic incident traces in a separate sandbox with independently varied velocity/diversity/rename signals. Do not execute actual ransomware.
4. Separate tuning and holdout traces by session and device. Choose thresholds on the tuning set only; report precision/recall, false-positive rate per hour, PR curve, median and p95 alert latency, sensor CPU/memory and missed-event rates on the held-out set.
5. Compare velocity-only baseline with the four-family heuristic; perform ablation per feature and confidence intervals by bootstrap over independent sessions. Acknowledge synthetic-versus-real domain shift.
6. Native Windows tests: compile with MSVC; run the self-owned inert child test and verify no unrelated process was targeted. This does not validate containment of real threats.

## Further engineering

A production design requires Windows process/file attribution, signed and maintained sensor components, secure event persistence, tamper resistance, robust access controls, independently reviewed response permissions, trusted allowlists, recovery strategy, and independent red-team/blue-team validation. Investigate ETW and minifilter architectures but verify feasibility and performance before claiming coverage.

Microsoft Learn: [Suspending Thread Execution](https://learn.microsoft.com/en-us/windows/win32/procthread/suspending-thread-execution) and [SuspendThread](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-suspendthread). The API is primarily for debugger-style control; improper thread suspension can create deadlocks. This is why the lab touches only its own inert child's primary thread.
