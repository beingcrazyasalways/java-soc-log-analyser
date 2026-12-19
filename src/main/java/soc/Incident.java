package soc;

import java.time.Instant;

/** A detected pattern worth an analyst's attention. */
public final class Incident {

    public enum Severity { MEDIUM, HIGH, CRITICAL }

    public enum Kind {
        BRUTE_FORCE,          // failed-login burst from one IP
        PORT_SCAN,            // many distinct ports probed by one IP
        OFF_HOURS_LOGIN,      // successful login 00:00-05:59 UTC
        SUCCESS_AFTER_BURST   // success from an IP that just brute-forced
    }

    private final Kind kind;
    private final Severity severity;
    private final String ip;
    private final String user;        // nullable
    private final Instant windowStart;
    private final Instant windowEnd;
    private final int eventCount;
    private final String detail;

    public Incident(Kind kind, Severity severity, String ip, String user,
                    Instant windowStart, Instant windowEnd, int eventCount, String detail) {
        this.kind = kind;
        this.severity = severity;
        this.ip = ip;
        this.user = user;
        this.windowStart = windowStart;
        this.windowEnd = windowEnd;
        this.eventCount = eventCount;
        this.detail = detail;
    }

    public Kind kind() { return kind; }
    public Severity severity() { return severity; }
    public String ip() { return ip; }
    public String user() { return user; }
    public Instant windowStart() { return windowStart; }
    public Instant windowEnd() { return windowEnd; }
    public int eventCount() { return eventCount; }
    public String detail() { return detail; }

    /** Sort key: severity first (CRITICAL on top), then earliest window. */
    public static int compareForReport(Incident a, Incident b) {
        int bySeverity = b.severity.ordinal() - a.severity.ordinal();
        if (bySeverity != 0) return bySeverity;
        return a.windowStart.compareTo(b.windowStart);
    }
}
