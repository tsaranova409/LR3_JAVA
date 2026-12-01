package ua.kpi.comsys.streams;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Gatherer;
import java.util.stream.Stream;

public class SecurityLogAnalyzer {

    public Optional<SecurityLog> findFirstCriticalEvent(
            Stream<SecurityLog> stream) {

        if (stream == null) {
            throw new IllegalArgumentException("Stream must not be null");
        }

        return stream
                .sequential()
                .filter(log -> "CRITICAL".equals(log.severityLevel()))
                .findFirst();
    }

    public List<SecurityLog> getLogsBeforeDeadline(
            Stream<SecurityLog> stream,
            LocalDateTime deadline) {

        if (stream == null || deadline == null) {
            throw new IllegalArgumentException(
                    "Stream and deadline must not be null"
            );
        }

        return stream
                .sequential()
                .takeWhile(log -> log.timestamp().isBefore(deadline))
                .toList();
    }

    public List<String> detectIpBursts(
            Stream<SecurityLog> stream,
            int burstThreshold,
            int maxIpsToReport) {

        if (stream == null) {
            throw new IllegalArgumentException("Stream must not be null");
        }

        if (burstThreshold <= 0 || maxIpsToReport <= 0) {
            throw new IllegalArgumentException(
                    "Threshold and report limit must be positive"
            );
        }

        return stream
                .sequential()
                .gather(createBurstGatherer(burstThreshold))
                .limit(maxIpsToReport)
                .toList();
    }

    private Gatherer<SecurityLog, BurstState, String> createBurstGatherer(
            int burstThreshold) {

        return Gatherer.ofSequential(
                BurstState::new,
                (state, log, downstream) -> {

                    String ip = log.ipAddress();


                    if (!Objects.equals(state.currentIp, ip)) {
                        state.currentIp = ip;
                        state.count = 0;
                        state.reported = false;
                    }


                    if (!state.reported) {
                        state.count++;

                        if (state.count >= burstThreshold) {
                            state.reported = true;
                            return downstream.push(ip);
                        }
                    }

                    return true;
                }
        );
    }

    private static class BurstState {
        private String currentIp;
        private int count;
        private boolean reported;
    }
}
