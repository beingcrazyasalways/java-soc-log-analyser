package soc;

import java.util.List;

/** Renders incidents as a human report or JSON (hand-rolled, no deps). */
public final class Report {

    private Report() {}

    public static String text(String sourceName, int totalLines, int parsedEvents,
                              int otherLines, List<Incident> incidents) {
        StringBuilder sb = new StringBuilder();
        sb.append("SOC log analysis - ").append(sourceName).append('\n');
        sb.append("Lines: ").append(totalLines)
          .append(" | recognised events: ").append(parsedEvents)
          .append(" | unrecognised: ").append(otherLines).append('\n');
        long critical = incidents.stream().filter(i -> i.severity() == Incident.Severity.CRITICAL).count();
        long high = incidents.stream().filter(i -> i.severity() == Incident.Severity.HIGH).count();
        long medium = incidents.stream().filter(i -> i.severity() == Incident.Severity.MEDIUM).count();
        sb.append("Incidents: ").append(incidents.size())
          .append(" (").append(critical).append(" critical, ")
          .append(high).append(" high, ").append(medium).append(" medium)\n");
        sb.append("-".repeat(72)).append('\n');
        if (incidents.isEmpty()) {
            sb.append("No incidents detected. Either a quiet log or thresholds too lax -\n")
              .append("check parse coverage above before trusting the silence.\n");
        }
        for (Incident i : incidents) {
            sb.append('[').append(i.severity()).append("] ").append(i.kind())
              .append("  ip=").append(i.ip());
            if (i.user() != null) sb.append("  user=").append(i.user());
            sb.append("  events=").append(i.eventCount()).append('\n');
            sb.append("    window: ").append(i.windowStart()).append(" .. ").append(i.windowEnd()).append('\n');
            sb.append("    ").append(i.detail()).append('\n');
        }
        return sb.toString();
    }

    public static String json(String sourceName, int totalLines, int parsedEvents,
                              int otherLines, List<Incident> incidents) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"source\": ").append(q(sourceName)).append(",\n");
        sb.append("  \"lines\": ").append(totalLines).append(",\n");
        sb.append("  \"recognisedEvents\": ").append(parsedEvents).append(",\n");
        sb.append("  \"unrecognisedLines\": ").append(otherLines).append(",\n");
        sb.append("  \"incidents\": [");
        for (int n = 0; n < incidents.size(); n++) {
            Incident i = incidents.get(n);
            sb.append(n == 0 ? "\n" : ",\n");
            sb.append("    {\n");
            sb.append("      \"kind\": ").append(q(i.kind().name())).append(",\n");
            sb.append("      \"severity\": ").append(q(i.severity().name())).append(",\n");
            sb.append("      \"ip\": ").append(q(i.ip())).append(",\n");
            sb.append("      \"user\": ").append(i.user() == null ? "null" : q(i.user())).append(",\n");
            sb.append("      \"windowStart\": ").append(q(i.windowStart().toString())).append(",\n");
            sb.append("      \"windowEnd\": ").append(q(i.windowEnd().toString())).append(",\n");
            sb.append("      \"eventCount\": ").append(i.eventCount()).append(",\n");
            sb.append("      \"detail\": ").append(q(i.detail())).append("\n");
            sb.append("    }");
        }
        sb.append(incidents.isEmpty() ? "]\n" : "\n  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    /** JSON string quoting with the escapes that matter. */
    static String q(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        return sb.append('"').toString();
    }
}
