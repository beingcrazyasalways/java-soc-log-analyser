package soc;

import java.time.Instant;

/**
 * One parsed log line, reduced to the fields detection needs.
 *
 * <p>Events that match no known pattern are kept as {@link Type#OTHER} with
 * only a timestamp (or none) so the analyser can report parse coverage
 * honestly instead of silently dropping lines.
 */
public final class LogEvent {

    public enum Type {
        LOGIN_SUCCESS,
        LOGIN_FAILURE,
        CONNECTION,   // a connection attempt to a specific port (scan signal)
        OTHER
    }

    private final Instant timestamp; // nullable when the line had no usable time
    private final Type type;
    private final String user;       // nullable
    private final String ip;         // nullable
    private final int port;          // -1 when unknown
    private final String raw;

    public LogEvent(Instant timestamp, Type type, String user, String ip, int port, String raw) {
        this.timestamp = timestamp;
        this.type = type;
        this.user = user;
        this.ip = ip;
        this.port = port;
        this.raw = raw;
    }

    public Instant timestamp() { return timestamp; }
    public Type type() { return type; }
    public String user() { return user; }
    public String ip() { return ip; }
    public int port() { return port; }
    public String raw() { return raw; }

    public boolean hasTimestamp() { return timestamp != null; }

    @Override
    public String toString() {
        return timestamp + " " + type + " user=" + user + " ip=" + ip + " port=" + port;
    }
}
