# SANAD | سَنَد

**Behavioral ransomware defense research lab** · Python · C++17 · Windows API

SANAD is a local-first, explainable prototype for investigating ransomware-like filesystem behavior. It combines a read-only directory sensor, a deterministic multi-signal risk detector, a controlled incident replay, an incident timeline and an exportable security operations dashboard. It is an academic MVP, not a production endpoint detection and response (EDR) product.

## الفكرة

سند يراقب تغيّرات الملفات ضمن مجلد يختاره المستخدم، ويحلل سرعة الأحداث وتنوع المسارات ونسبة إعادة التسمية والحذف وتغير ملف الطُعم. تعرض اللوحة الأدلة التي أدت إلى رفع درجة الخطر، وتسمح بإيقاف إعادة تشغيل الحادث الاصطناعي وإعادة تشغيله دون المساس بملفات المستخدم. تجربة WinAPI مستقلة توضح تعليق الخيط الرئيسي لعملية خاملة أنشأها البرنامج نفسه فقط، ثم استئنافه. لا يحتوي المشروع على برمجية فدية أو تشفير أو حذف لملفات المستخدم.

## Quick start | التشغيل

Requirements: Python 3.11+, modern browser. No Python packages required.

```powershell
# Windows PowerShell, from this repository
py -3.11 app.py
```

Open **http://127.0.0.1:8766**. On Linux/macOS use `python3 app.py`.

1. Select **Office activity** and watch the normal signal.
2. Select **Bulk backup**: many distinct writes can be elevated without being critical.
3. Select **Incident replay**: correlated signals cause a critical alert.
4. Select **Pause lab incident** to stop synthetic incident production; the score decays as the rolling window expires.
5. Resume the replay, run the benchmark, and export JSON or CSV reports.

### Real metadata sensor (opt-in)

Create a dedicated test directory and launch with its explicit path:

```powershell
mkdir demo-folder
py -3.11 app.py --watch demo-folder
```

Add/edit/rename a harmless test file manually in that directory. The sensor observes metadata approximately once per second, caps traversal at 10,000 entries, skips symlinks/reparse points on a best-effort basis, and withholds real paths from API output. It does not read file contents, identify the process that made a change, write decoys, or suspend real processes. For a decoy-change experiment, manually create `SANAD_DECOY.txt` in the test directory before starting the observer and then edit it. Use non-sensitive lab files only; do not choose a system or shared directory.

### Native Windows containment lab (separate opt-in executable)

With Visual Studio Build Tools and CMake installed on Windows:

```powershell
cmake -S native -B build
cmake --build build --config Release
.\build\Release\sanad_winapi_lab.exe
```

The executable starts an inert copy of itself, obtains the primary thread handle directly from `CreateProcessW`, demonstrates controlled `SuspendThread`/`ResumeThread`, reads owned-child I/O counters and waits for normal child exit. It does not accept a target PID or scan/suspend unrelated processes. The web dashboard's Pause button only pauses synthetic replay; it does not call this executable. Windows execution needs verification on Windows; the Python MVP is independent of this component.

## Architecture

```mermaid
flowchart LR
  A[Scoped directory sensor] --> C[Bounded event stream]
  B[Synthetic scenarios] --> C
  C --> D[Source-separated risk engine]
  D --> E[Explainable assessment]
  E --> F[Local SOC dashboard]
  E --> G[Incident timeline]
  G --> H[JSON / CSV export]
  F --> I[Pause synthetic replay only]
  J[Independent WinAPI lab] --> K[Owned inert child only]
```

| Component | Implementation |
| --- | --- |
| Directory sensor | Snapshot metadata, path identity-based inferred renames, degraded-state reporting |
| Risk engine | Bounded five-second rolling window; source + actor separation; four score contributions |
| Replay lab | Office, backup, incident and quiet scenarios; deterministic metadata only |
| Dashboard | Local-only HTTP, 1-second refresh, risk chart, event stream, evidence breakdown, incident transitions |
| API | Session-scoped mutation token and same-origin check; no CORS or arbitrary process control |
| Report | JSON snapshot and CSV incident timeline |
| Native prototype | Self-owned inert Windows child; primary-thread suspend/resume; distinct from detector |

## Explainable model

See [research design](docs/RESEARCH.md) for equations, assumptions and the evaluation plan. Score is a **heuristic index, not an attack probability**.

| Synthetic scenario (10 ticks, fixed seed) | Peak risk | First critical |
| --- | ---: | ---: |
| Office activity | 14/100 | None |
| Bulk backup | 63/100 | None (elevated) |
| Incident replay | 95/100 | Tick 2 |

These are executed synthetic scenario outputs, not detection accuracy or measured ransomware prevention. No real malware, personal data, or financial loss assumptions are used.

## Reproduce and test

```powershell
py -3.11 -m unittest discover -v
py -3.11 app.py --benchmark
```

The test suite covers score bounds, event expiry, source separation, duplicate paths, decoy creation, invalid inputs, containment policy, transition deduplication, metadata changes, rename inference, partial scans, symlinks and HTTP API security behavior. CI configuration includes Linux and Windows Python jobs plus a Windows native build/run job; check Actions for the actual hosted outcomes.

## Demo and graduation materials

- [Academic research design and threat model](docs/RESEARCH.md)
- [15-minute live defense presentation and 12-week roadmap](docs/DEMO.md)
- [API contract and integration notes](docs/API.md)
- [Security limitations and responsible use](SECURITY.md)

## Development status

Implemented: explainable risk engine, scoped metadata sensor, scenario replay, dashboard, reports, local API, tests. The native WinAPI lab is source code, not an independently validated Windows release. Planned: process-attributed ETW/minifilter telemetry with security review, proper incident persistence, authenticated management, evaluation with representative benign traces and authorized safe lab traces, and measured false-positive/negative rates. Do not deploy into production or use on systems without authorization.
