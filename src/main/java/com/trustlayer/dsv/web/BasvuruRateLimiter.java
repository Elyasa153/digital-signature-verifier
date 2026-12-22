package com.trustlayer.dsv.web;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * IP başına kayan pencere hız sınırı. Bean olan örnek /basvuru içindir (10 dakikada en fazla 5 başvuru);
 * SecurityConfig aynı sınıfı /login için kendi sınırıyla kullanır.
 */
@Component
class BasvuruRateLimiter {

    static final int MAX_REQUESTS = 5;
    static final Duration WINDOW = Duration.ofMinutes(10);

    private final ConcurrentHashMap<String, Deque<Instant>> hits = new ConcurrentHashMap<>();
    private final Clock clock;
    private final int maxRequests;

    @Autowired
    BasvuruRateLimiter() {
        this(Clock.systemUTC());
    }

    BasvuruRateLimiter(Clock clock) {
        this(clock, MAX_REQUESTS);
    }

    BasvuruRateLimiter(Clock clock, int maxRequests) {
        this.clock = clock;
        this.maxRequests = maxRequests;
    }

    /** Sınır aşılmadıysa isteği kaydeder ve true döner; aşıldıysa false. */
    boolean tryAcquire(String ip) {
        String key = key(ip);
        Instant now = clock.instant();
        Instant cutoff = now.minus(WINDOW);

        // Pencereyi geçmiş IP'ler atılır; yoksa her yeni IP belleği kalıcı olarak büyütür.
        // ponytail: her istekte tüm tabloyu tarar (son 10 dk'daki IP sayısı kadar); yük artarsa zamanlanmış temizliğe geç.
        hits.keySet().forEach(k -> hits.computeIfPresent(k, (kk, ts) -> prune(ts, cutoff)));

        boolean[] allowed = {false};
        // compute aynı anahtar için atomik çalışır: eşzamanlı istekler sınırı birlikte aşamaz.
        hits.compute(key, (k, ts) -> {
            Deque<Instant> q = ts == null ? new ArrayDeque<>() : ts;
            if (q.size() < maxRequests) {
                q.addLast(now);
                allowed[0] = true;
            }
            return q;
        });
        return allowed[0];
    }

    /** Son kaydı geri alır: başarılı giriş sınırdan düşmez, önceki hatalı denemeler sayılmaya devam eder. */
    void release(String ip) {
        hits.computeIfPresent(key(ip), (k, ts) -> {
            ts.pollLast();
            return ts.isEmpty() ? null : ts;
        });
    }

    private static String key(String ip) {
        return (ip == null || ip.isBlank()) ? "unknown" : ip;
    }

    /** Pencereden eski kayıtları atar; kuyruk boşaldıysa null döner (anahtar tablodan silinir). */
    private static Deque<Instant> prune(Deque<Instant> ts, Instant cutoff) {
        while (!ts.isEmpty() && ts.peekFirst().isBefore(cutoff)) {
            ts.pollFirst();
        }
        return ts.isEmpty() ? null : ts;
    }

    /** Bellekte kaydı tutulan IP sayısı. */
    int trackedIps() {
        return hits.size();
    }

    /** Testlerin birbirini etkilememesi için sayacı sıfırlar. */
    void reset() {
        hits.clear();
    }
}
