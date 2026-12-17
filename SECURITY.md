# Security and responsible use

SANAD is a local academic research prototype. Do not run real malware, test on third-party devices, or use the tool for operational endpoint protection. The dashboard never suspends an OS process. Native demonstration handles are limited to an inert process created by the same executable, and the demo is independent of scoring. It does not expose a PID input or privileged operation.

Use a dedicated test directory with harmless files. Directory polling is not transactional or race-free; it cannot guarantee visibility or isolation. Data may be missing due to access errors, rapid changes or scan limits. An elevated/critical score is a request for investigation, not proof of ransomware. Never expose the local dashboard to a network. No field efficacy or production suitability is asserted.

If you find a vulnerability, report it privately to the repository owner with a minimal non-destructive reproduction and version/commit information. Do not publish sensitive logs or exploit another user's system.
