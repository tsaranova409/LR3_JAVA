package ua.kpi.comsys.streams;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

@Timeout(value = 2, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class SecurityLogAnalyzerTest {

    private final SecurityLogAnalyzer analyzer =
            new SecurityLogAnalyzer();

    private final LocalDateTime startTime =
            LocalDateTime.of(2026, 12, 1, 12, 0);

    // створення тестової безпекової події
    private SecurityLog createLog(
            String ip, String severity, int seconds) {

        return new SecurityLog(
                ip,
                severity,
                "Test security event",
                startTime.plusSeconds(seconds)
        );
    }

    // тести пошуку критичної події

    @Test
    void findFirstCriticalEventReturnsFirstMatch() {
        SecurityLog first = createLog("192.168.0.1", "INFO", 0);
        SecurityLog second = createLog("192.168.0.2", "CRITICAL", 1);
        SecurityLog third = createLog("192.168.0.3", "CRITICAL", 2);

        Optional<SecurityLog> result =
                analyzer.findFirstCriticalEvent(
                        Stream.of(first, second, third)
                );

        assertEquals(Optional.of(second), result);
    }

    @Test
    void findFirstCriticalEventReturnsEmptyWhenNoMatch() {
        Stream<SecurityLog> stream = Stream.of(
                createLog("192.168.0.1", "INFO", 0),
                createLog("192.168.0.2", "WARNING", 1)
        );

        assertTrue(
                analyzer.findFirstCriticalEvent(stream).isEmpty()
        );
    }

    @Test
    void findFirstCriticalEventWorksWithInfiniteStream() {
        AtomicInteger counter = new AtomicInteger();

        Stream<SecurityLog> stream = Stream.generate(() -> {
            int index = counter.getAndIncrement();

            String severity = index == 5
                    ? "CRITICAL"
                    : "INFO";

            return createLog("192.168.0.1", severity, index);
        });

        Optional<SecurityLog> result =
                analyzer.findFirstCriticalEvent(stream);

        assertEquals(
                Optional.of(createLog("192.168.0.1", "CRITICAL", 5)),
                result
        );

        assertEquals(6, counter.get());
    }

    @Test
    void findFirstCriticalEventHandlesEmptyStream() {
        assertTrue(
                analyzer.findFirstCriticalEvent(Stream.empty())
                        .isEmpty()
        );
    }

    // тести фільтрації за дедлайном

    @Test
    void getLogsBeforeDeadlineReturnsExpectedLogs() {
        SecurityLog first = createLog("192.168.0.1", "INFO", 0);
        SecurityLog second = createLog("192.168.0.1", "INFO", 1);
        SecurityLog third = createLog("192.168.0.1", "INFO", 2);

        List<SecurityLog> result =
                analyzer.getLogsBeforeDeadline(
                        Stream.of(first, second, third),
                        startTime.plusSeconds(2)
                );

        assertEquals(List.of(first, second), result);
    }

    @Test
    void getLogsBeforeDeadlineWorksWithInfiniteStream() {
        AtomicInteger counter = new AtomicInteger();

        Stream<SecurityLog> stream = Stream.generate(() ->
                createLog(
                        "192.168.0.1",
                        "INFO",
                        counter.getAndIncrement()
                )
        );

        List<SecurityLog> result =
                analyzer.getLogsBeforeDeadline(
                        stream,
                        startTime.plusSeconds(5)
                );

        assertEquals(5, result.size());

        assertEquals(
                startTime.plusSeconds(4),
                result.getLast().timestamp()
        );

        assertEquals(6, counter.get());
    }

    @Test
    void getLogsBeforeDeadlineExcludesDeadline() {
        Stream<SecurityLog> stream = Stream.of(
                createLog("192.168.0.1", "INFO", 0)
        );

        assertTrue(
                analyzer.getLogsBeforeDeadline(stream, startTime)
                        .isEmpty()
        );
    }

    @Test
    void getLogsBeforeDeadlineHandlesEmptyStream() {
        assertTrue(
                analyzer.getLogsBeforeDeadline(
                        Stream.empty(), startTime
                ).isEmpty()
        );
    }

    // тести виявлення IP burst

    @Test
    void detectIpBurstsReturnsMatchingIps() {
        Stream<SecurityLog> stream = Stream.of(
                createLog("192.168.0.1", "INFO", 0),
                createLog("192.168.0.1", "INFO", 1),
                createLog("192.168.0.2", "INFO", 2),
                createLog("192.168.0.2", "INFO", 3),
                createLog("192.168.0.2", "INFO", 4)
        );

        List<String> result =
                analyzer.detectIpBursts(stream, 3, 5);

        assertEquals(List.of("192.168.0.2"), result);
    }

    @Test
    void detectIpBurstsReportsContinuousSeriesOnlyOnce() {
        Stream<SecurityLog> stream = Stream.of(
                createLog("192.168.0.1", "INFO", 0),
                createLog("192.168.0.1", "INFO", 1),
                createLog("192.168.0.1", "INFO", 2),
                createLog("192.168.0.1", "INFO", 3),
                createLog("192.168.0.1", "INFO", 4)
        );

        List<String> result =
                analyzer.detectIpBursts(stream, 2, 5);

        assertEquals(List.of("192.168.0.1"), result);
    }

    @Test
    void detectIpBurstsResetsCounterWhenIpChanges() {
        Stream<SecurityLog> stream = Stream.of(
                createLog("192.168.0.1", "INFO", 0),
                createLog("192.168.0.1", "INFO", 1),
                createLog("192.168.0.2", "INFO", 2),
                createLog("192.168.0.1", "INFO", 3)
        );

        assertTrue(
                analyzer.detectIpBursts(stream, 3, 5).isEmpty()
        );
    }

    @Test
    void detectIpBurstsWorksWithInfiniteStream() {
        AtomicInteger counter = new AtomicInteger();

        Stream<SecurityLog> stream = Stream.generate(() -> {
            int index = counter.getAndIncrement();
            String ip = "192.168.0." + (index / 3 + 1);

            return createLog(ip, "INFO", index);
        });

        List<String> result =
                analyzer.detectIpBursts(stream, 3, 2);

        assertEquals(
                List.of("192.168.0.1", "192.168.0.2"),
                result
        );

        assertEquals(6, counter.get());
    }

    @Test
    void detectIpBurstsRespectsReportLimit() {
        Stream<SecurityLog> stream = Stream.of(
                createLog("192.168.0.1", "INFO", 0),
                createLog("192.168.0.1", "INFO", 1),
                createLog("192.168.0.2", "INFO", 2),
                createLog("192.168.0.2", "INFO", 3)
        );

        List<String> result =
                analyzer.detectIpBursts(stream, 2, 1);

        assertEquals(List.of("192.168.0.1"), result);
    }

    @Test
    void detectIpBurstsSupportsThresholdOfOne() {
        Stream<SecurityLog> stream = Stream.of(
                createLog("192.168.0.1", "INFO", 0),
                createLog("192.168.0.2", "INFO", 1)
        );

        assertEquals(
                List.of("192.168.0.1", "192.168.0.2"),
                analyzer.detectIpBursts(stream, 1, 5)
        );
    }

    @Test
    void detectIpBurstsHandlesEmptyStream() {
        assertTrue(
                analyzer.detectIpBursts(Stream.empty(), 3, 5)
                        .isEmpty()
        );
    }

    // перевірка некоректних аргументів

    @Test
    void findFirstCriticalEventRejectsNullStream() {
        assertThrows(
                IllegalArgumentException.class,
                () -> analyzer.findFirstCriticalEvent(null)
        );
    }

    @Test
    void getLogsBeforeDeadlineRejectsNullStream() {
        assertThrows(
                IllegalArgumentException.class,
                () -> analyzer.getLogsBeforeDeadline(null, startTime)
        );
    }

    @Test
    void getLogsBeforeDeadlineRejectsNullDeadline() {
        assertThrows(
                IllegalArgumentException.class,
                () -> analyzer.getLogsBeforeDeadline(
                        Stream.empty(), null
                )
        );
    }

    @Test
    void detectIpBurstsRejectsNullStream() {
        assertThrows(
                IllegalArgumentException.class,
                () -> analyzer.detectIpBursts(null, 3, 5)
        );
    }

    @Test
    void detectIpBurstsRejectsInvalidThreshold() {
        assertThrows(
                IllegalArgumentException.class,
                () -> analyzer.detectIpBursts(Stream.empty(), 0, 5)
        );

        assertThrows(
                IllegalArgumentException.class,
                () -> analyzer.detectIpBursts(Stream.empty(), -1, 5)
        );
    }

    @Test
    void detectIpBurstsRejectsInvalidReportLimit() {
        assertThrows(
                IllegalArgumentException.class,
                () -> analyzer.detectIpBursts(Stream.empty(), 3, 0)
        );

        assertThrows(
                IllegalArgumentException.class,
                () -> analyzer.detectIpBursts(Stream.empty(), 3, -1)
        );
    }
}