package soc;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Year;
import java.util.ArrayList;
import java.util.List;

/**
 * java-soc-log-analyser - a small, dependency-free SOC triage CLI.
 *
 * <pre>
 *   java -cp out soc.Main &lt;logfile&gt; [--json]
 *        [--bf-threshold N] [--bf-window-min M]
 *        [--scan-threshold N] [--scan-window-min M]
 *        [--year YYYY]          (year for classic syslog timestamps)
 * </pre>
 *
 * Exit codes: 0 = analysed, 1 = critical incident found (CI-friendly),
 * 2 = usage / IO error.
 */
public final class Main {

    public static void main(String[] args) {
        String file = null;
        boolean json = false;
        int bfThreshold = 5, bfWindowMin = 10, scanThreshold = 8, scanWindowMin = 5;
        int year = Year.now().getValue();

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--json" -> json = true;
                case "--bf-threshold" -> bfThreshold = Integer.parseInt(args[++i]);
                case "--bf-window-min" -> bfWindowMin = Integer.parseInt(args[++i]);
                case "--scan-threshold" -> scanThreshold = Integer.parseInt(args[++i]);
                case "--scan-window-min" -> scanWindowMin = Integer.parseInt(args[++i]);
                case "--year" -> year = Integer.parseInt(args[++i]);
                case "--help", "-h" -> { usage(); return; }
                default -> {
                    if (file == null && !args[i].startsWith("--")) file = args[i];
                    else { System.err.println("Unknown argument: " + args[i]); usage(); System.exit(2); }
                }
            }
        }
        if (file == null) { usage(); System.exit(2); }

        List<String> lines;
        try {
            lines = Files.readAllLines(Path.of(file), StandardCharsets.UTF_8);
        } catch (IOException e) {
            System.err.println("error: cannot read " + file + " (" + e.getMessage() + ")");
            System.exit(2);
            return;
        }

        LogParser parser = new LogParser(year);
        List<LogEvent> events = new ArrayList<>();
        int recognised = 0, other = 0;
        for (String line : lines) {
            if (line.isBlank() || line.startsWith("#")) continue;
            LogEvent e = parser.parseLine(line);
            events.add(e);
            if (e.type() == LogEvent.Type.OTHER) other++; else recognised++;
        }

        Detector detector = new Detector(bfThreshold, Duration.ofMinutes(bfWindowMin),
                scanThreshold, Duration.ofMinutes(scanWindowMin), 0, 6);
        List<Incident> incidents = detector.analyse(events);

        String name = Path.of(file).getFileName().toString();
        System.out.print(json
                ? Report.json(name, lines.size(), recognised, other, incidents)
                : Report.text(name, lines.size(), recognised, other, incidents));

        boolean critical = incidents.stream()
                .anyMatch(i -> i.severity() == Incident.Severity.CRITICAL);
        System.exit(critical ? 1 : 0);
    }

    private static void usage() {
        System.out.println("""
                java-soc-log-analyser - SOC triage for auth logs

                Usage: java -cp out soc.Main <logfile> [options]
                  --json                emit JSON instead of text
                  --bf-threshold N      failed logins per window = brute force (default 5)
                  --bf-window-min M     brute-force window in minutes (default 10)
                  --scan-threshold N    distinct ports per window = port scan (default 8)
                  --scan-window-min M   scan window in minutes (default 5)
                  --year YYYY           year for classic syslog timestamps (default: current)

                Exit codes: 0 analysed · 1 critical incident found · 2 usage/IO error
                """);
    }
}
