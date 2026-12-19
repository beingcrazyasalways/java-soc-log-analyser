# java-soc-log-analyser

A small, dependency-free SOC triage CLI in Java: point it at an auth log and
it reports brute-force bursts, port scans, off-hours logins, and — the
correlation that matters most — a successful login right after a brute-force
burst from the same IP.

Built as the Java companion to my
[SOC Log Triage Console](https://github.com/beingcrazyasalways/soc-log-triage)
demo: same detection ideas, rebuilt as a batch CLI an analyst can run on a
jump host with nothing but a JDK.

## What it detects

| Incident | Rule (defaults, all tunable) | Severity |
|---|---|---|
| `BRUTE_FORCE` | ≥5 failed logins from one IP in 10 min | HIGH (CRITICAL at 3× threshold) |
| `PORT_SCAN` | ≥8 distinct ports probed by one IP in 5 min | HIGH |
| `SUCCESS_AFTER_BURST` | successful login ≤30 min after a burst from the same IP | CRITICAL |
| `OFF_HOURS_LOGIN` | successful login 00:00–05:59 UTC | MEDIUM |

Exit code is `1` when a CRITICAL incident is found, so it drops into cron/CI
as a cheap tripwire.

## Run it

Requires JDK 17+. No Maven, no dependencies — plain `javac`.

```bash
./build.sh                                  # compile to out/
./run.sh samples/sample-auth.log            # analyse the bundled sample
./run.sh /var/log/auth.log --json           # JSON output
./run.sh auth.log --bf-threshold 8 --bf-window-min 15
./run-tests.sh                              # 43 tests, plain-Java harness
```

The sample log is **synthetic** (seeded generator, labelled in-file):
a normal workday plus one brute-force burst ending in a success, one port
scan, and one 03:12 login. Regenerate it any time with
`java -cp out soc.SampleLogGenerator`.

## Sample output (real run on the bundled sample)

```
SOC log analysis - sample-auth.log
Lines: 70 | recognised events: 66 | unrecognised: 2
Incidents: 4 (2 critical, 1 high, 1 medium)
------------------------------------------------------------------------
[CRITICAL] BRUTE_FORCE  ip=198.51.100.77  events=24
    window: 2026-12-18T14:02:15Z .. 2026-12-18T14:08:45Z
    24 failed logins in 6 min; users tried: ubuntu, root, admin
[CRITICAL] SUCCESS_AFTER_BURST  ip=198.51.100.77  user=admin  events=1
    window: 2026-12-18T14:11:59Z .. 2026-12-18T14:11:59Z
    Successful login for 'admin' within 30 min of a brute-force burst from the same IP - treat as possible compromise
[HIGH] PORT_SCAN  ip=192.0.2.55  events=14
    window: 2026-12-18T16:40:00Z .. 2026-12-18T16:44:07Z
    14 distinct ports probed in 4 min: [22, 23, 25, 53, 80, 110, 143, 443, 993, 3306, 3389, 5432, 8080, 8443]
[MEDIUM] OFF_HOURS_LOGIN  ip=203.0.113.10  user=suryansh  events=1
    window: 2026-12-18T03:12:44Z .. 2026-12-18T03:12:44Z
    Successful login for 'suryansh' at 03:12 UTC (outside 0:00-6:00 window)
```

## Engineering notes

- **Parsing** (`LogParser`): regexes over OpenSSH-style messages
  (`Failed password for ...`, `Accepted publickey for ...`,
  `Invalid user ...`, `Connection from ... port N`). Two timestamp shapes:
  ISO-8601 and classic syslog. Classic syslog omits the year, so `--year`
  supplies it — the same ambiguity real tooling resolves the same way.
  Unmatched lines become `OTHER` events and are counted in the report, so
  parse coverage is honest rather than silently lossy.
- **Detection** (`Detector`): events grouped by IP, sorted, then swept with
  a two-pointer sliding window. Overall O(n log n) (the sort dominates).
  When a rule fires, the sweep extends to the end of the burst, so a
  200-attempt attack produces one incident with `events=200`, not 196
  overlapping ones.
- **Correlation**: brute-force bursts record their end time per IP; a later
  success from that IP within 30 minutes is promoted to
  `SUCCESS_AFTER_BURST` (CRITICAL) instead of a plain off-hours note.
- **Tests**: 43 assertions in a plain-Java harness (`TestMain`) — parser
  shapes, burst merging, slow-drip rejection, same-port non-scan, the 30-min
  correlation boundary, JSON escaping, and generator determinism (seed 42).
  No JUnit, so the repo builds anywhere a JDK exists.
- **Honest scope**: this is triage, not a SIEM. It reads one log format
  family, keeps everything in memory, and its thresholds are starting points
  to tune per environment — not a substitute for centralised detection.

## Layout

```
src/main/java/soc/   Main, LogParser, LogEvent, Detector, Incident, Report, SampleLogGenerator
src/test/java/soc/   TestMain (43 tests)
samples/             sample-auth.log (synthetic) + sample-output.txt (real run)
build.sh run.sh run-tests.sh
```

MIT licensed. Part of my security portfolio — see also the
[Phishing Awareness Trainer](https://github.com/beingcrazyasalways/phishing-awareness-trainer).
