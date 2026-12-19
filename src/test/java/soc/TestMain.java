package soc;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Dependency-free test harness (no JUnit — the repo builds with plain javac).
 * Run via ./run-tests.sh. Exits non-zero on the first failure summary.
 */
public final class TestMain {

    private static int passed = 0, failed = 0;

    public static void main(String[] args) {
        parserTests();
        bruteForceTests();
        portScanTests();
        successPatternTests();
        reportTests();
        generatorTests();

        System.out.println();
        System.out.println("Tests: " + passed + " passed, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }

    // -- tiny assertion helpers ---------------------------------------------

    private static void check(String name, boolean condition) {
        if (condition) { passed++; System.out.println("  ok  " + name); }
        else { failed++; System.out.println("FAIL  " + name); }
    }

    private static void checkEq(String name, Object expected, Object actual) {
        boolean ok = expected == null ? actual == null : expected.equals(actual);
        if (!ok) System.out.println("      expected=" + expected + " actual=" + actual);
        check(name, ok);
    }

    private static LogEvent ev(String iso, LogEvent.Type type, String user, String ip, int port) {
        return new LogEvent(Instant.parse(iso), type, user, ip, port, "");
    }

    // -- parser --------------------------------------------------------------

    private static void parserTests() {
        System.out.println("Parser:");
        LogParser p = new LogParser(2026);

        LogEvent f = p.parseLine("2026-12-18T10:15:23Z bastion sshd[1]: Failed password for admin from 1.2.3.4 port 51234 ssh2");
        checkEq("failed password type", LogEvent.Type.LOGIN_FAILURE, f.type());
        checkEq("failed password user", "admin", f.user());
        checkEq("failed password ip", "1.2.3.4", f.ip());
        checkEq("failed password port", 51234, f.port());
        checkEq("ISO timestamp", Instant.parse("2026-12-18T10:15:23Z"), f.timestamp());

        LogEvent inv = p.parseLine("2026-12-18T10:16:00Z bastion sshd[1]: Failed password for invalid user oracle from 5.6.7.8 port 40000 ssh2");
        checkEq("invalid-user failure user", "oracle", inv.user());

        LogEvent ok = p.parseLine("2026-12-18T10:17:00Z bastion sshd[1]: Accepted publickey for suryansh from 9.9.9.9 port 44123 ssh2");
        checkEq("accepted type", LogEvent.Type.LOGIN_SUCCESS, ok.type());

        LogEvent probe = p.parseLine("2026-12-18T10:18:00Z bastion sshd[1]: Invalid user test from 3.3.3.3");
        checkEq("invalid user probe = failure", LogEvent.Type.LOGIN_FAILURE, probe.type());

        LogEvent conn = p.parseLine("2026-12-18T10:19:00Z bastion sshd[1]: Connection from 4.4.4.4 port 3389");
        checkEq("connection type", LogEvent.Type.CONNECTION, conn.type());
        checkEq("connection port", 3389, conn.port());

        LogEvent classic = p.parseLine("Dec 18 10:20:30 bastion sshd[1]: Failed password for root from 1.1.1.1 port 22 ssh2");
        checkEq("classic syslog timestamp", Instant.parse("2026-12-18T10:20:30Z"), classic.timestamp());

        LogEvent junk = p.parseLine("some totally unrelated line");
        checkEq("junk line = OTHER", LogEvent.Type.OTHER, junk.type());
        check("junk line has no timestamp", !junk.hasTimestamp());
    }

    // -- brute force -----------------------------------------------------------

    private static void bruteForceTests() {
        System.out.println("Brute force:");
        Detector d = new Detector(); // 5 failures / 10 min

        List<LogEvent> burst = new ArrayList<>();
        for (int i = 0; i < 7; i++) {
            burst.add(ev("2026-12-18T14:0" + i + ":00Z", LogEvent.Type.LOGIN_FAILURE, "admin", "1.2.3.4", 50000 + i));
        }
        List<Incident> inc = d.analyse(burst);
        checkEq("7 failures in 7 min = 1 incident", 1, inc.size());
        checkEq("incident kind", Incident.Kind.BRUTE_FORCE, inc.get(0).kind());
        checkEq("incident count covers whole burst", 7, inc.get(0).eventCount());
        checkEq("7 failures = HIGH (not critical)", Incident.Severity.HIGH, inc.get(0).severity());

        List<LogEvent> slow = new ArrayList<>();
        for (int i = 0; i < 5; i++) { // one failure every 6 minutes: never 5 in a 10-min window
            slow.add(ev("2026-12-18T1" + i + ":00:00Z", LogEvent.Type.LOGIN_FAILURE, "admin", "1.2.3.4", 50000));
        }
        checkEq("slow drip = no incident", 0, d.analyse(slow).size());

        List<LogEvent> big = new ArrayList<>();
        Instant base = Instant.parse("2026-12-18T14:00:00Z");
        for (int i = 0; i < 20; i++) {
            big.add(new LogEvent(base.plusSeconds(i * 20L), LogEvent.Type.LOGIN_FAILURE, "root", "6.6.6.6", 50000, ""));
        }
        List<Incident> bigInc = d.analyse(big);
        checkEq("20 failures = one incident", 1, bigInc.size());
        checkEq("20 failures = CRITICAL", Incident.Severity.CRITICAL, bigInc.get(0).severity());

        // Two separate bursts an hour apart = two incidents.
        List<LogEvent> two = new ArrayList<>(burst);
        for (int i = 0; i < 6; i++) {
            two.add(ev("2026-12-18T15:0" + i + ":00Z", LogEvent.Type.LOGIN_FAILURE, "root", "1.2.3.4", 51000 + i));
        }
        checkEq("two bursts = two incidents", 2, d.analyse(two).size());

        // Custom threshold respected.
        Detector strict = new Detector(3, Duration.ofMinutes(10), 8, Duration.ofMinutes(5), 0, 6);
        checkEq("threshold 3 catches 4 failures", 1, strict.analyse(burst.subList(0, 4)).size());
    }

    // -- port scan -------------------------------------------------------------

    private static void portScanTests() {
        System.out.println("Port scan:");
        Detector d = new Detector(); // 8 distinct ports / 5 min
        List<LogEvent> scan = new ArrayList<>();
        int[] ports = {22, 80, 443, 3306, 3389, 8080, 25, 53, 110, 143};
        Instant base = Instant.parse("2026-12-18T16:40:00Z");
        for (int i = 0; i < ports.length; i++) {
            scan.add(new LogEvent(base.plusSeconds(i * 20L), LogEvent.Type.CONNECTION, null, "7.7.7.7", ports[i], ""));
        }
        List<Incident> inc = d.analyse(scan);
        checkEq("10 ports in ~3 min = 1 incident", 1, inc.size());
        checkEq("scan kind", Incident.Kind.PORT_SCAN, inc.get(0).kind());

        // Same port repeatedly is not a scan.
        List<LogEvent> samePort = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            samePort.add(new LogEvent(base.plusSeconds(i * 10L), LogEvent.Type.CONNECTION, null, "7.7.7.7", 443, ""));
        }
        checkEq("same port x12 = no scan", 0, d.analyse(samePort).size());
    }

    // -- success patterns --------------------------------------------------------

    private static void successPatternTests() {
        System.out.println("Success patterns:");
        Detector d = new Detector();

        List<LogEvent> events = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            events.add(ev("2026-12-18T14:0" + i + ":00Z", LogEvent.Type.LOGIN_FAILURE, "admin", "8.8.8.8", 50000));
        }
        events.add(ev("2026-12-18T14:09:00Z", LogEvent.Type.LOGIN_SUCCESS, "admin", "8.8.8.8", 51234));
        List<Incident> inc = d.analyse(events);
        check("success after burst flagged",
                inc.stream().anyMatch(i -> i.kind() == Incident.Kind.SUCCESS_AFTER_BURST));
        check("success after burst is CRITICAL",
                inc.stream().anyMatch(i -> i.kind() == Incident.Kind.SUCCESS_AFTER_BURST
                        && i.severity() == Incident.Severity.CRITICAL));

        List<LogEvent> night = List.of(
                ev("2026-12-18T03:12:00Z", LogEvent.Type.LOGIN_SUCCESS, "suryansh", "2.2.2.2", 44123));
        List<Incident> nightInc = d.analyse(night);
        checkEq("03:12 login = 1 incident", 1, nightInc.size());
        checkEq("off-hours kind", Incident.Kind.OFF_HOURS_LOGIN, nightInc.get(0).kind());
        checkEq("off-hours severity MEDIUM", Incident.Severity.MEDIUM, nightInc.get(0).severity());

        List<LogEvent> day = List.of(
                ev("2026-12-18T11:12:00Z", LogEvent.Type.LOGIN_SUCCESS, "suryansh", "2.2.2.2", 44123));
        checkEq("daytime login = clean", 0, d.analyse(day).size());

        // Success an hour after a burst is outside the 30-min correlation.
        List<LogEvent> late = new ArrayList<>(events);
        late.set(late.size() - 1, ev("2026-12-18T15:30:00Z", LogEvent.Type.LOGIN_SUCCESS, "admin", "8.8.8.8", 51234));
        check("late success not correlated",
                d.analyse(late).stream().noneMatch(i -> i.kind() == Incident.Kind.SUCCESS_AFTER_BURST));
    }

    // -- report -------------------------------------------------------------------

    private static void reportTests() {
        System.out.println("Report:");
        Incident inc = new Incident(Incident.Kind.BRUTE_FORCE, Incident.Severity.HIGH,
                "1.2.3.4", null, Instant.parse("2026-12-18T14:00:00Z"),
                Instant.parse("2026-12-18T14:07:00Z"), 7, "7 failed logins; users tried: admin, \"root\"");
        String json = Report.json("x.log", 100, 90, 10, List.of(inc));
        check("JSON has kind", json.contains("\"kind\": \"BRUTE_FORCE\""));
        check("JSON escapes quotes", json.contains("\\\"root\\\""));
        check("JSON null user", json.contains("\"user\": null"));
        String text = Report.text("x.log", 100, 90, 10, List.of(inc));
        check("text report has severity", text.contains("[HIGH] BRUTE_FORCE"));
        String empty = Report.text("x.log", 5, 5, 0, List.of());
        check("empty report explains silence", empty.contains("No incidents detected"));
    }

    // -- generator ------------------------------------------------------------------

    private static void generatorTests() {
        System.out.println("Generator:");
        List<String> a = SampleLogGenerator.generate();
        List<String> b = SampleLogGenerator.generate();
        checkEq("generator is deterministic (seed 42)", a, b);
        check("sample labelled synthetic", a.get(0).contains("SYNTHETIC"));

        LogParser p = new LogParser(2026);
        List<LogEvent> events = new ArrayList<>();
        for (String line : a) {
            if (!line.startsWith("#")) events.add(p.parseLine(line));
        }
        List<Incident> inc = new Detector().analyse(events);
        check("sample yields brute force", inc.stream().anyMatch(i -> i.kind() == Incident.Kind.BRUTE_FORCE));
        check("sample yields port scan", inc.stream().anyMatch(i -> i.kind() == Incident.Kind.PORT_SCAN));
        check("sample yields success-after-burst", inc.stream().anyMatch(i -> i.kind() == Incident.Kind.SUCCESS_AFTER_BURST));
        check("sample yields off-hours", inc.stream().anyMatch(i -> i.kind() == Incident.Kind.OFF_HOURS_LOGIN));
    }
}
