package com.trustlayer.dsv.arac;

import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.cert.CRLReason;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import com.trustlayer.dsv.common.Algorithm;
import com.trustlayer.dsv.document.TemplateUploads;
import com.trustlayer.dsv.institution.AnahtarIstegi;
import com.trustlayer.dsv.institution.InstitutionRegistry;
import com.trustlayer.dsv.ra.RegistrationAuthority;
import com.trustlayer.dsv.signature.PdfVerifier;
import com.trustlayer.dsv.signature.Verdict;
import com.trustlayer.dsv.signature.VerificationResult;

/** Gizli anahtar kurumda kalır: araç gerçek sunucudan yalnız zaman damgası alır. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
class KurumAraciTest {

    private static final char[] PASSWORD = "kurum-parolasi".toCharArray();
    private static final RequestPostProcessor ADMIN = user("ca-yonetici").roles("CA_ADMIN");

    @TempDir
    static Path runtime;

    @TempDir
    Path local;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("dsv.runtime-dir", runtime::toString);
        r.add("dsv.keystore-password", () -> "test-parola");
    }

    @LocalServerPort
    int port;

    @Autowired
    MockMvc mvc;

    @Autowired
    RegistrationAuthority ra;

    @Autowired
    InstitutionRegistry registry;

    @Autowired
    TemplateUploads uploads;

    @Autowired
    PdfVerifier verifier;

    /** Başvurudan doğrulamaya: sunucu gizli anahtarı hiç görmez, sertifikadaki ad onaylanan başvurudan gelir. */
    @Test
    void institutionSignsOnItsOwnComputer(CapturedOutput log) throws Exception {
        // İstekte başka kurumun adı var; sertifikaya geçmemeli.
        String csr = newKey(local, "Örnek Devlet Hastanesi", "RSA_2048");
        mvc.perform(multipart("/basvuru").file(new MockMultipartFile("csr", "kurum.csr", null, csr.getBytes()))
                        .with(csrf()).param("kod", "yerel").param("ad", "Yerel İmza Kurumu")
                        .param("algoritma", "ECDSA_P256").param("yetkili", "X").param("eposta", "x@yerel.example"))
                .andExpect(content().string(containsString("adresine gönderildi")));
        ra.confirm("yerel", code(log, "yerel"));
        ra.approve("yerel", "test");

        assertFalse(registry.holdsKey("yerel"));
        assertFalse(Files.exists(runtime.resolve("institutions/yerel.p12")));
        assertThrows(IllegalArgumentException.class, () -> registry.signingIdentity("yerel"));
        assertTrue(registry.all().stream().anyMatch(i -> i.id().equals("yerel") && i.algorithm() == Algorithm.RSA_2048));

        uploads.save("yerel", "rapor", Files.readAllBytes(Path.of(
                "src/main/resources/document-templates/ornek-hastane/saglik-raporu.json")),
                Files.readAllBytes(Path.of("data/records/ornek-hastane/saglik-raporu.csv")), null);
        RequestPostProcessor operator = user("yerel").roles("INSTITUTION");
        mvc.perform(get("/panel").with(operator)).andExpect(content().string(containsString("Gizli anahtarınız bu sunucuda değil")));
        byte[] unsigned = mvc.perform(post("/panel").with(csrf()).with(operator)
                        .param("belge", "yerel/rapor").param("kayitNo", "SR-2026-0101"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsByteArray();
        assertEquals(Verdict.UNSIGNED, verifier.verify(unsigned).verdict());
        Files.write(local.resolve("rapor-imzasiz.pdf"), unsigned);
        downloadCertificate("yerel");

        assertEquals("", sign(local, "kurum.pem", "http://localhost:" + port));
        VerificationResult result = verifier.verify(Files.readAllBytes(local.resolve("rapor-imzali.pdf")));
        assertEquals(Verdict.VALID, result.verdict(), result.detail());
        assertEquals("Yerel İmza Kurumu", result.signer());
        assertNotNull(result.evidence().timestamp());

        // Damga alınamazsa damgasız belge bırakılmaz; var olan çıktının üzerine de yazılmaz.
        assertTrue(sign(local, "kurum.pem", "http://localhost:" + port).contains("üzerine yazılmadı"));
        Files.delete(local.resolve("rapor-imzali.pdf"));
        assertTrue(sign(local, "kurum.pem", "http://localhost:1").contains("Zaman damgası alınamadı"));
        assertFalse(Files.exists(local.resolve("rapor-imzali.pdf")));
    }

    /** Çalınan anahtar yenilemede geri dönemez, iki yenileme öncesinden bile. */
    @Test
    void renewalNeedsFreshKey(CapturedOutput log) throws Exception {
        String first = newKey(local.resolve("1"), "Yenilenen", "ECDSA_P256");
        String second = newKey(local.resolve("2"), "Yenilenen", "ECDSA_P256");
        enroll(log, "yerel-yenilenen", first);
        assertThrows(IllegalArgumentException.class, () -> ra.apply("kopya", "Kopya Kurum", null, "X", "x@kopya.example", first));

        ra.revoke("yerel-yenilenen", "test", CRLReason.KEY_COMPROMISE, "");
        assertThrows(IllegalArgumentException.class, () -> ra.renew("yerel-yenilenen", "test"));
        assertThrows(IllegalArgumentException.class, () -> ra.renew("yerel-yenilenen", "test", first));
        assertTrue(ra.isRevoked("yerel-yenilenen"));
        mvc.perform(get("/yonetim").with(ADMIN)).andExpect(content().string(containsString("name=\"csr\"")));
        mvc.perform(multipart("/yonetim/yenile").file(new MockMultipartFile("csr", "y.csr", null, second.getBytes()))
                .with(csrf()).with(ADMIN).param("kod", "yerel-yenilenen"));
        assertFalse(ra.isRevoked("yerel-yenilenen"));

        ra.revoke("yerel-yenilenen", "test", CRLReason.KEY_COMPROMISE, "");
        assertThrows(IllegalArgumentException.class, () -> ra.renew("yerel-yenilenen", "test", first));
    }

    @Test
    void badRequestsAreRejected() throws Exception {
        String csr = newKey(local, "Bozuk", "ECDSA_P256");
        String[] lines = csr.split("\n");
        // Son satırdaki imza baytlarından biri değişir: anahtarın sahibi olduğu kanıtlanamaz.
        int last = lines.length - 2;
        char c = lines[last].charAt(0);
        lines[last] = (c == 'A' ? 'B' : 'A') + lines[last].substring(1);
        assertThrows(IllegalArgumentException.class, () -> AnahtarIstegi.parse(String.join("\n", lines)));

        KeyPairGenerator weak = KeyPairGenerator.getInstance("RSA");
        weak.initialize(1024);
        StringWriter pem = new StringWriter();
        try (JcaPEMWriter w = new JcaPEMWriter(pem)) {
            w.writeObject(AnahtarIstegi.request(weak.generateKeyPair(), "Zayıf"));
        }
        assertTrue(assertThrows(IllegalArgumentException.class, () -> AnahtarIstegi.parse(pem.toString()))
                .getMessage().contains("Desteklenmeyen anahtar"));

        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> AnahtarIstegi.parse("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"))
                .getMessage().contains("gizli anahtar var"));
        assertThrows(IllegalArgumentException.class, () -> AnahtarIstegi.parse("merhaba"));
    }

    @Test
    void toolProtectsTheKey(CapturedOutput log) throws Exception {
        String csr = newKey(local, "Korunan", "ECDSA_P256");
        byte[] key = Files.readAllBytes(local.resolve("kurum.p12"));
        assertTrue(run("anahtar", "--ad", "Korunan", "--klasor", local.toString()).contains("üzerine yazılmadı"));
        Files.delete(local.resolve("kurum.csr"));
        assertTrue(run("anahtar", "--ad", "Korunan", "--klasor", local.toString()).contains("üzerine yazılmadı"));
        assertArrayEquals(key, Files.readAllBytes(local.resolve("kurum.p12")));
        assertEquals(1, KurumAraci.run(new String[] { "anahtar", "--ad", "X" }, "kisa".toCharArray(),
                new PrintStream(new ByteArrayOutputStream())));

        // Başka kurumun sertifikasıyla imzalanamaz.
        enroll(log, "korunan", csr);
        Files.writeString(local.resolve("rapor-imzasiz.pdf"), "önemsiz");
        downloadCertificate("ornek-hastane");
        assertTrue(sign(local, "kurum.pem", "http://localhost:" + port).contains("bu anahtara ait değil"));
    }

    private String newKey(Path dir, String name, String algorithm) throws Exception {
        String out = run("anahtar", "--ad", name, "--algoritma", algorithm, "--klasor", dir.toString());
        assertFalse(out.contains("Hata"), out);
        return Files.readString(dir.resolve("kurum.csr"));
    }

    private void enroll(CapturedOutput log, String id, String csr) {
        ra.apply(id, "Kurum " + id, null, "X", "x@" + id + ".example", csr);
        ra.confirm(id, code(log, id));
        ra.approve(id, "test");
    }

    private void downloadCertificate(String id) throws Exception {
        Files.write(local.resolve("kurum.pem"), mvc.perform(get("/panel/sertifika").with(user(id).roles("INSTITUTION")))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsByteArray());
    }

    /** @return hata metni; imzalandıysa boş */
    private String sign(Path dir, String certificate, String server) {
        String out = run("imzala", "--anahtar", dir.resolve("kurum.p12").toString(), "--sertifika",
                dir.resolve(certificate).toString(), "--sunucu", server, "--belge", dir.resolve("rapor-imzasiz.pdf").toString());
        return out.contains("Hata") ? out : "";
    }

    private static String run(String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int exit = KurumAraci.run(args, PASSWORD, new PrintStream(out, true, StandardCharsets.UTF_8));
        String text = out.toString(StandardCharsets.UTF_8);
        assertEquals(text.contains("Hata") ? 1 : 0, exit);
        return text;
    }

    private static String code(CapturedOutput log, String id) {
        Matcher m = Pattern.compile("doğrulama kodu: (\\d{6}) \\(başvuru " + Pattern.quote(id) + "\\)").matcher(log.getOut());
        assertTrue(m.find(), "kod günlükte yok: " + id);
        return m.group(1);
    }
}
