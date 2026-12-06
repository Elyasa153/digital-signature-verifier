package com.trustlayer.dsv.web;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import org.junit.jupiter.api.Test;

/** Hafta 8: kayan pencere sınırı ve süresi dolan IP kayıtlarının bellekten atılması. */
class BasvuruRateLimiterTest {

    @Test
    void sixthRequestInWindowIsRejectedAndAllowedAgainAfterWindow() {
        MutableClock clock = new MutableClock();
        var limiter = new BasvuruRateLimiter(clock);
        for (int i = 0; i < 5; i++) {
            assertTrue(limiter.tryAcquire("203.0.113.7"));
        }
        assertFalse(limiter.tryAcquire("203.0.113.7"));
        assertTrue(limiter.tryAcquire("203.0.113.8"), "başka IP etkilenmemeli");

        clock.advance(BasvuruRateLimiter.WINDOW.plusSeconds(1));
        assertTrue(limiter.tryAcquire("203.0.113.7"));
    }

    @Test
    void expiredIpEntriesAreRemoved() {
        MutableClock clock = new MutableClock();
        var limiter = new BasvuruRateLimiter(clock);
        for (int i = 1; i <= 100; i++) {
            limiter.tryAcquire("198.51.100." + i);
        }
        assertEquals(100, limiter.trackedIps());

        clock.advance(BasvuruRateLimiter.WINDOW.plusSeconds(1));
        limiter.tryAcquire("203.0.113.7");
        assertEquals(1, limiter.trackedIps(), "pencereyi geçmiş IP'ler bellekte kalmamalı");
    }

    static class MutableClock extends Clock {
        private Instant now = Instant.parse("2026-12-06T12:00:00Z");

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    }
}
