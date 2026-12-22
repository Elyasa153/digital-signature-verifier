package com.trustlayer.dsv.web;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.CookieManager;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Hafta 8: ters vekil sunucu (yerel ağdan gelen istek) X-Forwarded-For gönderdiğinde hız sınırı gerçek istemci IP'sine
 * uygulanır. MockMvc Tomcat'in RemoteIpValve'ini çalıştırmaz; gerçek sunucuya istek atılır.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ProxyIpTest {

    @TempDir
    static Path runtime;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("dsv.runtime-dir", runtime::toString);
        r.add("dsv.keystore-password", () -> "test-parola");
    }

    @LocalServerPort
    int port;

    final HttpClient client = HttpClient.newBuilder().cookieHandler(new CookieManager()).build();

    @Test
    void rateLimitUsesForwardedClientIpBehindLocalProxy() throws Exception {
        for (int i = 1; i <= 5; i++) {
            assertEquals(200, apply("203.0.113.7", "vekil-a-" + i).statusCode());
        }
        assertEquals(429, apply("203.0.113.7", "vekil-a-6").statusCode());
        HttpResponse<String> other = apply("203.0.113.8", "vekil-b-1");
        assertEquals(200, other.statusCode(), "vekil arkasındaki başka istemci sınıra takılmamalı");
        assertTrue(other.body().contains("adresine gönderildi"), other.body());
        assertTrue(other.body().contains("sunucu günlüğüne yazılır"), "e-posta sunucusu yokken demo notu görünmeli");
    }

    private HttpResponse<String> apply(String clientIp, String kod) throws Exception {
        String page = client.send(HttpRequest.newBuilder(uri()).build(), HttpResponse.BodyHandlers.ofString()).body();
        Matcher m = Pattern.compile("name=\"_csrf\"\\s+value=\"([^\"]+)\"").matcher(page);
        assertTrue(m.find(), "CSRF alanı yok");
        String form = "_csrf=" + enc(m.group(1)) + "&kod=" + enc(kod) + "&ad=" + enc("Vekil Test Kurumu")
                + "&algoritma=ECDSA_P256&yetkili=" + enc("Yetkili") + "&eposta=" + enc("yetkili@" + kod + ".example");
        HttpRequest post = HttpRequest.newBuilder(uri())
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("X-Forwarded-For", clientIp)
                .POST(HttpRequest.BodyPublishers.ofString(form))
                .build();
        return client.send(post, HttpResponse.BodyHandlers.ofString());
    }

    private URI uri() {
        return URI.create("http://localhost:" + port + "/basvuru");
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
