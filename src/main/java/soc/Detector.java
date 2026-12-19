package soc;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Sliding-window detectors over parsed events.
 *
 * <p>Algorithm (brute force / port scan): group events by source IP, sort by
 * time, then sweep with a two-pointer window - for each event, drop events
 * older than the window, and check the rule against what remains. That is
 * O(n log n) overall (the sort dominates) and O(n) memory per IP in the
 * worst case. When a rule fires we record one incident per burst and skip
 * ahead past the burst, so a 200-attempt attack yields one incident with
 * count=200, not 196 overlapping ones.
 *
 * <p>Thresholds are constructor parameters with SOC-sensible defaults, so an
 * analyst can tune them per environment (a jump host and a public bastion
 * deserve different sensitivity).
 */
public final class Detector {

    private final int bruteForceThreshold;   // failures per window
    private final Duration bruteForceWindow;
    private final int scanPortThreshold;     // distinct ports per window
    private final Duration scanWindow;
    private final int offHoursStart;         // inclusive hour (UTC)
    private final int offHoursEnd;           // exclusive hour (UTC)

    public Detector() {
        this(5, Duration.ofMinutes(10), 8, Duration.ofMinutes(5), 0, 6);
    }

    public Detector(int bruteForceThreshold, Duration bruteForceWindow,
                    int scanPortThreshold, Duration scanWindow,
                    int offHoursStart, int offHoursEnd) {
        this.bruteForceThreshold = bruteForceThreshold;
        this.bruteForceWindow = bruteForceWindow;
        this.scanPortThreshold = scanPortThreshold;
        this.scanWindow = scanWindow;
        this.offHoursStart = offHoursStart;
        this.offHoursEnd = offHoursEnd;
    }

    /** Run all detectors. Events without timestamps or IPs are skipped. */
    public List<Incident> analyse(List<LogEvent> events) {
        List<LogEvent> usable = new ArrayList<>();
        for (LogEvent e : events) {
            if (e.hasTimestamp() && e.ip() != null) usable.add(e);
        }
        usable.sort(Comparator.comparing(LogEvent::timestamp));

        Map<String, List<LogEvent>> byIp = new HashMap<>();
        for (LogEvent e : usable) {
            byIp.computeIfAbsent(e.ip(), k -> new ArrayList<>()).add(e);
        }

        List<Incident> incidents = new ArrayList<>();
        // Remember brute-force IPs + last failure time for the
        // success-after-burst correlation.
        Map<String, Instant> lastBurstEndByIp = new HashMap<>();

        for (Map.Entry<String, List<LogEvent>> entry : byIp.entrySet()) {
            String ip = entry.getKey();
            List<LogEvent> ipEvents = entry.getValue(); // already time-sorted
            detectBruteForce(ip, ipEvents, incidents, lastBurstEndByIp);
            detectPortScan(ip, ipEvents, incidents);
        }
        detectSuccessPatterns(usable, lastBurstEndByIp, incidents);

        incidents.sort(Incident::compareForReport);
        return incidents;
    }

    // -- Brute force -------------------------------------------------------

    private void detectBruteForce(String ip, List<LogEvent> ipEvents,
                                  List<Incident> out, Map<String, Instant> lastBurstEndByIp) {
        List<LogEvent> failures = filter(ipEvents, LogEvent.Type.LOGIN_FAILURE);
        Deque<LogEvent> window = new ArrayDeque<>();
        int i = 0;
        while (i < failures.size()) {
            LogEvent e = failures.get(i);
            window.addLast(e);
            while (!window.isEmpty()
                    && Duration.between(window.peekFirst().timestamp(), e.timestamp())
                               .compareTo(bruteForceWindow) > 0) {
                window.pollFirst();
            }
            if (window.size() >= bruteForceThreshold) {
                // Burst found: extend to the end of the burst (consecutive
                // failures each within one window of the previous) so the
                // incident count reflects the whole attack.
                Instant start = window.peekFirst().timestamp();
                int count = window.size();
                Instant end = e.timestamp();
                Set<String> users = new HashSet<>();
                for (LogEvent w : window) if (w.user() != null) users.add(w.user());
                int j = i + 1;
                while (j < failures.size()
                        && Duration.between(end, failures.get(j).timestamp())
                                   .compareTo(bruteForceWindow) <= 0) {
                    end = failures.get(j).timestamp();
                    if (failures.get(j).user() != null) users.add(failures.get(j).user());
                    count++;
                    j++;
                }
                Incident.Severity sev = count >= bruteForceThreshold * 3
                        ? Incident.Severity.CRITICAL : Incident.Severity.HIGH;
                out.add(new Incident(Incident.Kind.BRUTE_FORCE, sev, ip, null, start, end, count,
                        count + " failed logins in " + minutesBetween(start, end)
                                + " min; users tried: " + String.join(", ", users)));
                lastBurstEndByIp.put(ip, end);
                window.clear();
                i = j;
            } else {
                i++;
            }
        }
    }

    // -- Port scan ----------------------------------------------------------

    private void detectPortScan(String ip, List<LogEvent> ipEvents, List<Incident> out) {
        List<LogEvent> conns = filter(ipEvents, LogEvent.Type.CONNECTION);
        Deque<LogEvent> window = new ArrayDeque<>();
        int i = 0;
        while (i < conns.size()) {
            LogEvent e = conns.get(i);
            window.addLast(e);
            while (!window.isEmpty()
                    && Duration.between(window.peekFirst().timestamp(), e.timestamp())
                               .compareTo(scanWindow) > 0) {
                window.pollFirst();
            }
            Set<Integer> ports = new HashSet<>();
            for (LogEvent w : window) if (w.port() > 0) ports.add(w.port());
            if (ports.size() >= scanPortThreshold) {
                Instant start = window.peekFirst().timestamp();
                Instant end = e.timestamp();
                int count = window.size();
                int j = i + 1;
                while (j < conns.size()
                        && Duration.between(end, conns.get(j).timestamp())
                                   .compareTo(scanWindow) <= 0) {
                    end = conns.get(j).timestamp();
                    if (conns.get(j).port() > 0) ports.add(conns.get(j).port());
                    count++;
                    j++;
                }
                List<Integer> sortedPorts = new ArrayList<>(ports);
                sortedPorts.sort(Integer::compareTo);
                out.add(new Incident(Incident.Kind.PORT_SCAN, Incident.Severity.HIGH, ip, null,
                        start, end, count,
                        ports.size() + " distinct ports probed in " + minutesBetween(start, end)
                                + " min: " + sortedPorts));
                window.clear();
                i = j;
            } else {
                i++;
            }
        }
    }

    // -- Successful-login patterns ------------------------------------------

    private void detectSuccessPatterns(List<LogEvent> usable,
                                       Map<String, Instant> lastBurstEndByIp,
                                       List<Incident> out) {
        for (LogEvent e : usable) {
            if (e.type() != LogEvent.Type.LOGIN_SUCCESS) continue;
            Instant burstEnd = lastBurstEndByIp.get(e.ip());
            boolean afterBurst = burstEnd != null
                    && !e.timestamp().isBefore(burstEnd)
                    && Duration.between(burstEnd, e.timestamp()).toMinutes() <= 30;
            int hour = e.timestamp().atZone(ZoneOffset.UTC).getHour();
            boolean offHours = hour >= offHoursStart && hour < offHoursEnd;

            if (afterBurst) {
                // The single most important correlation in auth logs: the
                // attacker may have guessed right.
                out.add(new Incident(Incident.Kind.SUCCESS_AFTER_BURST,
                        Incident.Severity.CRITICAL, e.ip(), e.user(),
                        e.timestamp(), e.timestamp(), 1,
                        "Successful login for '" + e.user() + "' within 30 min of a "
                                + "brute-force burst from the same IP - treat as possible compromise"));
            } else if (offHours) {
                out.add(new Incident(Incident.Kind.OFF_HOURS_LOGIN,
                        Incident.Severity.MEDIUM, e.ip(), e.user(),
                        e.timestamp(), e.timestamp(), 1,
                        "Successful login for '" + e.user() + "' at "
                                + String.format("%02d:%02d UTC", hour,
                                        e.timestamp().atZone(ZoneOffset.UTC).getMinute())
                                + " (outside " + offHoursStart + ":00-" + offHoursEnd + ":00 window)"));
            }
        }
    }

    // -- helpers --------------------------------------------------------------

    private static List<LogEvent> filter(List<LogEvent> events, LogEvent.Type type) {
        List<LogEvent> out = new ArrayList<>();
        for (LogEvent e : events) if (e.type() == type) out.add(e);
        return out;
    }

    private static long minutesBetween(Instant a, Instant b) {
        return Math.max(1, Duration.between(a, b).toMinutes());
    }
}
