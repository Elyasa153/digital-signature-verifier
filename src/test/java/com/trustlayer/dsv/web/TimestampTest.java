package com.trustlayer.dsv.web;

import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.math.BigInteger;
import java.nio.file.Path;
import java.security.cert.CRLReason;

import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import com.trustlayer.dsv.ra.RegistrationAuthority;

/** RFC 3161 uç noktası ve damganın doğrulama sayfasındaki görünümü. */
@SpringBootTest
@AutoConfigureMockMvc
class TimestampTest {

    @TempDir
    static Path runtime;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("dsv.runtime-dir", runtime::toString);
        r.add("dsv.keystore-password", () -> "test-parola");
    }

    @Autowired
    MockMvc mvc;

    @Autowired
    RegistrationAuthority ra;

    /** Yanıt isteğe bağlı: aynı özet ve aynı nonce. Oturum ve CSRF belirteci gerekmez. */
    @Test
    void endpointStampsDigest() throws Exception {
        TimeStampRequestGenerator gen = new TimeStampRequestGenerator();
        gen.setCertReq(true);
        TimeStampRequest request = gen.generate(TSPAlgorithms.SHA256, new byte[32], BigInteger.valueOf(42));
        TimeStampResponse response = stamp(request.getEncoded());
        response.validate(request);
        assertNotNull(response.getTimeStampToken());
    }

    @Test
    void badRequestsAreRejected() throws Exception {
        TimeStampResponse garbage = stamp("bozuk".getBytes());
        assertEquals(PKIStatus.REJECTION, garbage.getStatus());
        assertNull(garbage.getTimeStampToken());

        byte[] sha1 = new TimeStampRequestGenerator().generate(TSPAlgorithms.SHA1, new byte[20]).getEncoded();
        assertEquals(PKIStatus.REJECTION, stamp(sha1).getStatus());

        mvc.perform(post("/tsa").contentType("application/timestamp-query").content(new byte[5000]))
                .andExpect(status().isContentTooLarge());
    }

    /** İptalden önce damgalanmış belge sayfada geçerli görünür ve nedenini söyler. */
    @Test
    void verifyPageExplainsTimestamp() throws Exception {
        byte[] pdf = mvc.perform(post("/panel").with(csrf()).with(user("ornek-hastane").roles("INSTITUTION"))
                        .param("belge", "ornek-hastane/saglik-raporu").param("kayitNo", "SR-2026-0101"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsByteArray();
        Thread.sleep(1100); // CRL ve damga saniye hassasiyetinde
        ra.revoke("ornek-hastane", "test", CRLReason.SUPERSEDED, "");

        mvc.perform(multipart("/dogrula").file(new MockMultipartFile("pdf", "b.pdf", "application/pdf", pdf)))
                .andExpect(content().string(containsString("Belge geçerli")))
                .andExpect(content().string(containsString("imza iptalden önce damgalanmış")))
                .andExpect(content().string(containsString("Zaman damgası (RFC 3161)")))
                .andExpect(content().string(containsString("Yerine yeni sertifika verildi")));
    }

    private TimeStampResponse stamp(byte[] request) throws Exception {
        return new TimeStampResponse(mvc.perform(post("/tsa").contentType("application/timestamp-query").content(request))
                .andExpect(status().isOk())
                .andExpect(content().contentType("application/timestamp-reply"))
                .andReturn().getResponse().getContentAsByteArray());
    }
}
