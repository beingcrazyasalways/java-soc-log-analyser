package soc;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses auth/syslog-style lines into {@link LogEvent}s.
 *
 * <p>Two timestamp shapes are supported:
 * <ul>
 *   <li>ISO-8601 at line start: {@code 2026-12-18T10:15:23Z host sshd[1]: ...}</li>
 *   <li>Classic syslog: {@code Dec 18 10:15:23 host sshd[1]: ...} - classic
 *       syslog omits the year, so the caller supplies one (default: current
 *       year). This is the same ambiguity real SOC tooling has to resolve.</li>
 * </ul>
 *
 * <p>Recognised messages (OpenSSH-flavoured, the format most Linux auth logs
 * actually use):
 * <ul>
 *   <li>{@code Failed password for [invalid user] X from IP port N}</li>
 *   <li>{@code Accepted password/publickey for X from IP port N}</li>
 *   <li>{@code Connection from IP port N} / {@code Connection attempt ... port N}</li>
 * </ul>
 * Anything else becomes {@link LogEvent.Type#OTHER} - counted, never hidden.
 */
public final class LogParser {

    private static final Pattern ISO_TS =
            Pattern.compile("^(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?)\\s+");
    private static final Pattern SYSLOG_TS =
            Pattern.compile("^([A-Z][a-z]{2})\\s+(\\d{1,2})\\s+(\\d{2}):(\\d{2}):(\\d{2})\\s+");
    private static final Pattern FAILED =
            Pattern.compile("Failed (?:password|publickey) for (?:invalid user )?(\\S+) from (\\S+) port (\\d+)");
    private static final Pattern ACCEPTED =
            Pattern.compile("Accepted (?:password|publickey) for (\\S+) from (\\S+) port (\\d+)");
    private static final Pattern CONNECTION =
            Pattern.compile("Connection(?: attempt)? from (\\S+) port (\\d+)");
    private static final Pattern INVALID_USER =
            Pattern.compile("Invalid user (\\S+) from (\\S+)");

    private static final DateTimeFormatter SYSLOG_FMT =
            DateTimeFormatter.ofPattern("MMM d HH:mm:ss yyyy", Locale.ENGLISH);

    private final int syslogYear;

    public LogParser(int syslogYear) {
        this.syslogYear = syslogYear;
    }

    /** Parse one line. Never throws: unparseable input yields an OTHER event. */
    public LogEvent parseLine(String line) {
        String raw = line;
        Instant ts = null;
        String rest = line;

        Matcher iso = ISO_TS.matcher(line);
        if (iso.find()) {
            ts = parseIso(iso.group(1));
            rest = line.substring(iso.end());
        } else {
            Matcher sys = SYSLOG_TS.matcher(line);
            if (sys.find()) {
                ts = parseSyslog(sys);
                rest = line.substring(sys.end());
            }
        }

        Matcher m = FAILED.matcher(rest);
        if (m.find()) {
            return new LogEvent(ts, LogEvent.Type.LOGIN_FAILURE,
                    m.group(1), m.group(2), Integer.parseInt(m.group(3)), raw);
        }
        m = ACCEPTED.matcher(rest);
        if (m.find()) {
            return new LogEvent(ts, LogEvent.Type.LOGIN_SUCCESS,
                    m.group(1), m.group(2), Integer.parseInt(m.group(3)), raw);
        }
        m = INVALID_USER.matcher(rest);
        if (m.find()) {
            // An invalid-user probe is a failed login attempt for detection.
            return new LogEvent(ts, LogEvent.Type.LOGIN_FAILURE,
                    m.group(1), m.group(2), -1, raw);
        }
        m = CONNECTION.matcher(rest);
        if (m.find()) {
            return new LogEvent(ts, LogEvent.Type.CONNECTION,
                    null, m.group(1), Integer.parseInt(m.group(2)), raw);
        }
        return new LogEvent(ts, LogEvent.Type.OTHER, null, null, -1, raw);
    }

    private Instant parseIso(String text) {
        try {
            return Instant.parse(text);
        } catch (DateTimeParseException e) {
            try {
                // Offset without colon, e.g. +0530 - normalise then retry.
                String fixed = text.replaceFirst("([+-]\\d{2})(\\d{2})$", "$1:$2");
                return java.time.OffsetDateTime.parse(fixed).toInstant();
            } catch (DateTimeParseException e2) {
                return null;
            }
        }
    }

    private Instant parseSyslog(Matcher m) {
        try {
            String text = String.format("%s %s %s:%s:%s %d",
                    m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), syslogYear);
            LocalDateTime ldt = LocalDateTime.parse(text, SYSLOG_FMT);
            return ldt.toInstant(ZoneOffset.UTC);
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}
