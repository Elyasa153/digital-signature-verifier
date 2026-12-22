package com.trustlayer.dsv.web;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Path;
import java.security.cert.CRLReason;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import com.trustlayer.dsv.common.Algorithm;
import com.trustlayer.dsv.document.DocumentGenerator;
import com.trustlayer.dsv.institution.InstitutionRegistry;
import com.trustlayer.dsv.ra.Application.Status;
import com.trustlayer.dsv.ra.RegistrationAuthority;
import com.trustlayer.dsv.signature.PdfSigner;
import com.trustlayer.dsv.signature.PdfVerifier;
import com.trustlayer.dsv.signature.Verdict;

/** K11: başvuru → e-posta kodu → CA yöneticisi onayı → operatör girişi; red, iptal, rol ayrımı, parolalar. */
@SpringBootTest
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
class KurumBasvuruTest {

    @TempDir
    static Path runtime;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("dsv.runtime-dir", runtime::toString);
        r.add("dsv.keystore-password", () -> "test-parola");
        r.add("dsv.admin-password", () -> "yonetici-parola");
        r.add("dsv.demo-password", () -> "demo-parola");
    }

    @Autowired
    MockMvc mvc;

    @Autowired
    RegistrationAuthority ra;

    @Autowired
    BasvuruRateLimiter rateLimiter;

    @BeforeEach
    void resetRateLimiter() {
        rateLimiter.reset();
    }

    @Autowired
    InstitutionRegistry registry;

    @Autowired
    DocumentGenerator generator;

    @Autowired
    PdfSigner signer;

    @Autowired
    PdfVerifier verifier;

    static final RequestPostProcessor ADMIN = user("ca-yonetici").roles("CA_ADMIN");

    @Test
    void appliedConfirmedApprovedInstitutionCanLogIn(CapturedOutput log) throws Exception {
        apply("ornek-belediye", "yetkili@ornek-belediye.example");
        mvc.perform(post("/basvuru/kod").with(csrf()).param("kod", "ornek-belediye")
                        .param("dogrulamaKodu", code(log, "ornek-belediye")))
                .andExpect(content().string(containsString("CA yöneticisinin onayını bekliyor")));

        String password = (String) mvc.perform(post("/yonetim/onay").with(csrf()).with(ADMIN).param("kod", "ornek-belediye"))
                .andExpect(redirectedUrl("/yonetim"))
                .andReturn().getFlashMap().get("yeniParola");
        assertNotNull(password);

        mvc.perform(formLogin("/login").user("ornek-belediye").password(password))
                .andExpect(redirectedUrl("/panel"))
                .andExpect(authenticated().withUsername("ornek-belediye").withRoles("INSTITUTION"));
        mvc.perform(get("/panel").with(user("ornek-belediye").roles("INSTITUTION")))
                .andExpect(content().string(containsString("henüz belge şablonu tanımlanmamış")));
        mvc.perform(get("/yonetim").with(ADMIN))
                .andExpect(content().string(containsString("EPOSTA_DOGRULANDI")))
                .andExpect(content().string(containsString("ONAY")))
                .andExpect(content().string(containsString("Örnek Belediye Kurumu")));
    }

    @Test
    void cannotApproveBeforeEmailIsConfirmed() throws Exception {
        apply("dogrulanmamis", "a@dogrulanmamis.example");
        mvc.perform(post("/yonetim/onay").with(csrf()).with(ADMIN).param("kod", "dogrulanmamis"))
                .andExpect(redirectedUrl("/yonetim"));
        assertEquals(Status.KOD_BEKLIYOR, durum("dogrulanmamis"));
        mvc.perform(formLogin("/login").user("dogrulanmamis").password("herhangi")).andExpect(unauthenticated());
    }

    @Test
    void tooManyWrongCodesCloseTheApplication(CapturedOutput log) throws Exception {
        apply("kaba-kuvvet", "a@kaba-kuvvet.example");
        String real = code(log, "kaba-kuvvet");
        String wrong = real.equals("000000") ? "111111" : "000000";
        for (int i = 0; i < 5; i++) {
            mvc.perform(post("/basvuru/kod").with(csrf()).param("kod", "kaba-kuvvet").param("dogrulamaKodu", wrong));
        }
        mvc.perform(post("/basvuru/kod").with(csrf()).param("kod", "kaba-kuvvet").param("dogrulamaKodu", real))
                .andExpect(content().string(containsString("kod beklemiyor")));
        assertEquals(Status.REDDEDILDI, durum("kaba-kuvvet"));
    }

    @Test
    void duplicateOrReservedIdIsRejected() throws Exception {
        for (String id : new String[] { "ornek-hastane", "ca-yonetici" }) {
            mvc.perform(post("/basvuru").with(csrf()).param("kod", id).param("ad", "Taklit Kurum")
                            .param("algoritma", "RSA_2048").param("yetkili", "X").param("eposta", "x@taklit.example"))
                    .andExpect(content().string(containsString("class=\"hata\"")));
        }
    }

    /** Doğrulama sayfası imzalayanı adıyla gösterir: kayıtlı bir kurumun adıyla ikinci kurum açılamaz. */
    @Test
    void registeredNameCannotBeTaken() throws Exception {
        for (String ad : new String[] { "Örnek Devlet Hastanesi", "  ÖRNEK  DEVLET HASTANESİ ", "ÖRNEK DEVLET HASTANESI" }) {
            mvc.perform(post("/basvuru").with(csrf()).param("kod", "taklit").param("ad", ad)
                            .param("algoritma", "RSA_2048").param("yetkili", "X").param("eposta", "x@taklit.example"))
                    .andExpect(content().string(containsString("Bu adla kayıtlı bir kurum zaten var")));
        }
    }

    /** Aynı adlı iki başvurudan yalnız biri onaylanır; onaylanan iptal edilince ad yeniden kullanılabilir. */
    @Test
    void sameNameIsApprovedOnceUntilRevoked(CapturedOutput log) throws Exception {
        for (String id : new String[] { "ayni-ad-1", "ayni-ad-2" }) {
            ra.apply(id, "Aynı Adlı Kurum", Algorithm.ECDSA_P256, "X", "x@ayni.example");
            ra.confirm(id, code(log, id));
        }
        ra.approve("ayni-ad-1", "test");
        assertThrows(IllegalArgumentException.class, () -> ra.approve("ayni-ad-2", "test"));
        assertEquals(Status.ONAY_BEKLIYOR, durum("ayni-ad-2"));

        ra.revoke("ayni-ad-1", "test", CRLReason.SUPERSEDED, "");
        ra.approve("ayni-ad-2", "test");
        assertEquals(Status.ONAYLANDI, durum("ayni-ad-2"));
    }

    @Test
    void rejectedApplicationIsAudited() throws Exception {
        apply("reddedilecek", "a@reddedilecek.example");
        mvc.perform(post("/yonetim/red").with(csrf()).with(ADMIN).param("kod", "reddedilecek").param("gerekce", "kimlik doğrulanamadı"));
        assertEquals(Status.REDDEDILDI, durum("reddedilecek"));
        mvc.perform(get("/yonetim").with(ADMIN)).andExpect(content().string(containsString("kimlik doğrulanamadı")));
    }

    /** UC-3 yönetim ekranından: iptal edilen kurum belge üretemez. */
    @Test
    void revokedInstitutionCannotSign(CapturedOutput log) throws Exception {
        apply("iptal-edilecek", "a@iptal-edilecek.example");
        mvc.perform(post("/basvuru/kod").with(csrf()).param("kod", "iptal-edilecek")
                .param("dogrulamaKodu", code(log, "iptal-edilecek")));
        mvc.perform(post("/yonetim/onay").with(csrf()).with(ADMIN).param("kod", "iptal-edilecek"));
        // Formda olmayan RFC 5280 sebebi (CA'nın kendi anahtarı) reddedilir, iptal olmaz.
        mvc.perform(post("/yonetim/iptal").with(csrf()).with(ADMIN).param("kod", "iptal-edilecek")
                .param("sebep", "CA_COMPROMISE"));
        assertTrue(!ra.isRevoked("iptal-edilecek"));
        mvc.perform(post("/yonetim/iptal").with(csrf()).with(ADMIN).param("kod", "iptal-edilecek")
                .param("sebep", "KEY_COMPROMISE").param("gerekce", "anahtar sızdı"));

        assertTrue(ra.isRevoked("iptal-edilecek"));
        mvc.perform(post("/panel").with(csrf()).with(user("iptal-edilecek").roles("INSTITUTION"))
                        .param("belge", "iptal-edilecek/transkript").param("kayitNo", "1"))
                .andExpect(status().isForbidden())
                .andExpect(content().string(containsString("sertifikası iptal edilmiş")));
        mvc.perform(get("/yonetim").with(ADMIN))
                .andExpect(content().string(containsString("anahtar sızdı")))
                .andExpect(content().string(containsString("Gizli anahtar ele geçirildi")))
                .andExpect(content().string(containsString(">Onaylandı<")));
    }

    /** Roller ayrık: yönetici belge üretemez, operatör yönetim ekranına giremez. */
    @Test
    void rolesAreSeparated() throws Exception {
        mvc.perform(post("/panel").with(csrf()).with(ADMIN)
                        .param("belge", "ornek-hastane/saglik-raporu").param("kayitNo", "SR-2026-0101"))
                .andExpect(status().isForbidden());
        mvc.perform(get("/yonetim").with(user("ornek-hastane").roles("INSTITUTION")))
                .andExpect(status().isForbidden());
        mvc.perform(post("/yonetim/iptal").with(csrf()).with(user("ornek-hastane").roles("INSTITUTION"))
                        .param("kod", "ornek-universite"))
                .andExpect(status().isForbidden());
        assertTrue(!ra.isRevoked("ornek-universite"));
    }

    /** Parolalar ortam değişkeninden; eski sabit "kurum123" ve keystore parolası artık giriş açmaz. */
    @Test
    void passwordsComeFromConfigurationOnly() throws Exception {
        mvc.perform(formLogin("/login").user("ornek-hastane").password("demo-parola")).andExpect(authenticated());
        mvc.perform(formLogin("/login").user("ornek-hastane").password("kurum123")).andExpect(unauthenticated());
        mvc.perform(formLogin("/login").user("ornek-hastane").password("test-parola")).andExpect(unauthenticated());
        mvc.perform(formLogin("/login").user("ca-yonetici").password("yonetici-parola"))
                .andExpect(redirectedUrl("/yonetim"));
    }

    @Test
    void applicationFormNeedsCsrfToken() throws Exception {
        mvc.perform(post("/basvuru").param("kod", "csrfsiz").param("ad", "Csrfsiz Kurum").param("algoritma", "RSA_2048")
                        .param("yetkili", "X").param("eposta", "x@csrfsiz.example"))
                .andExpect(status().isForbidden());
        mvc.perform(get("/basvuru")).andExpect(content().string(containsString("name=\"_csrf\"")))
                .andExpect(content().string(not(containsString("class=\"hata\""))));
    }


    /** Hafta 7: Aynı IP'den 10 dakikada 5 başvurudan fazlası HTTP 429 alır. */
    @Test
    void sixthApplicationFromSameIpReturnsTooManyRequests() throws Exception {
        for (int i = 1; i <= 5; i++) {
            mvc.perform(post("/basvuru").with(csrf())
                            .with(req -> { req.setRemoteAddr("10.0.0.5"); return req; })
                            .param("kod", "hiz-test-" + i).param("ad", "Hız Test Kurumu " + i)
                            .param("algoritma", "ECDSA_P256").param("yetkili", "Yetkili")
                            .param("eposta", "yetkili" + i + "@hiztest.example"))
                    .andExpect(status().isOk());
        }
        mvc.perform(post("/basvuru").with(csrf())
                        .with(req -> { req.setRemoteAddr("10.0.0.5"); return req; })
                        .param("kod", "hiz-test-6").param("ad", "Hız Test Kurumu 6")
                        .param("algoritma", "ECDSA_P256").param("yetkili", "Yetkili")
                        .param("eposta", "yetkili6@hiztest.example"))
                .andExpect(status().isTooManyRequests())
                .andExpect(content().string(containsString("Çok fazla başvuru yaptınız")));
    }

    private void apply(String id, String email) throws Exception {
        mvc.perform(post("/basvuru").with(csrf()).param("kod", id).param("ad", "Örnek Belediye Kurumu " + id)
                        .param("algoritma", "ECDSA_P256").param("yetkili", "Ayşe Yılmaz").param("eposta", email))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("adresine gönderildi")));
    }

    private static String code(CapturedOutput log, String id) {
        Matcher m = Pattern.compile("doğrulama kodu: (\\d{6}) \\(başvuru " + Pattern.quote(id) + "\\)").matcher(log.getOut());
        assertTrue(m.find(), "kod günlükte yok: " + id);
        return m.group(1);
    }

    private Status durum(String id) {
        return ra.applications().stream().filter(a -> a.id().equals(id)).findFirst().orElseThrow().status();
    }

    /** Sınır IP'ye konur: on hatalı denemeden sonra doğru parola da reddedilir, başka IP etkilenmez. */
    @Test
    void failedLoginsAreLimitedPerIp() throws Exception {
        for (int i = 1; i <= 9; i++) {
            loginFrom("203.0.113.50", "yanlis-" + i).andExpect(redirectedUrl("/login?error"));
        }
        // Başarılı giriş hakkı ne tüketir ne de önceki hatalı denemeleri siler.
        loginFrom("203.0.113.50", "demo-parola").andExpect(authenticated());
        loginFrom("203.0.113.50", "yanlis-10").andExpect(redirectedUrl("/login?error"));
        loginFrom("203.0.113.50", "demo-parola").andExpect(redirectedUrl("/login?sinir")).andExpect(unauthenticated());
        loginFrom("203.0.113.51", "demo-parola").andExpect(authenticated());
        mvc.perform(get("/login").param("sinir", "")).andExpect(content().string(containsString("Çok fazla hatalı deneme")));
    }

    private ResultActions loginFrom(String ip, String password) throws Exception {
        return mvc.perform(post("/login").with(csrf()).with(r -> {
            r.setRemoteAddr(ip);
            return r;
        }).param("username", "ornek-hastane").param("password", password));
    }

    /** Sertifika değişince kurum aynı kodla imzalamaya devam eder; eski belgesi de geçerli kalır, eski parola kalmaz. */
    @Test
    void supersededCertificateIsRenewed(CapturedOutput log) throws Exception {
        String oldPassword = enroll(log, "yenilenen");
        byte[] before = signAs("yenilenen");
        Thread.sleep(1100); // CRL ve damga saniye hassasiyetinde
        assertTrue(!renewalOffered("yenilenen"));
        ra.revoke("yenilenen", "test", CRLReason.SUPERSEDED, "");
        assertTrue(renewalOffered("yenilenen"));
        String newPassword = renew("yenilenen");
        assertNotNull(newPassword);

        assertTrue(!ra.isRevoked("yenilenen"));
        assertEquals(Verdict.VALID, verifier.verify(before).verdict());
        assertEquals(Verdict.VALID, verifier.verify(signAs("yenilenen")).verdict());
        mvc.perform(formLogin("/login").user("yenilenen").password(oldPassword)).andExpect(unauthenticated());
        mvc.perform(formLogin("/login").user("yenilenen").password(newPassword)).andExpect(authenticated());
        mvc.perform(get("/yonetim").with(ADMIN)).andExpect(content().string(containsString("YENILEME")));
    }

    /** Anahtar çalındıysa yenileme eski anahtarın imzalarını kurtarmaz. */
    @Test
    void renewalAfterKeyCompromiseKeepsOldSignaturesRevoked(CapturedOutput log) throws Exception {
        enroll(log, "calinan");
        byte[] before = signAs("calinan");
        Thread.sleep(1100);
        ra.revoke("calinan", "test", CRLReason.KEY_COMPROMISE, "");
        assertNotNull(renew("calinan"));
        assertEquals(Verdict.REVOKED, verifier.verify(before).verdict());
        assertEquals(Verdict.VALID, verifier.verify(signAs("calinan")).verdict());
    }

    @Test
    void renewalNeedsRevocationWithContinuingAuthority(CapturedOutput log) throws Exception {
        String password = enroll(log, "yetkisi-alinan");
        assertNull(renew("yetkisi-alinan"), "iptal edilmemiş sertifika yenilenmez");
        ra.revoke("yetkisi-alinan", "test", CRLReason.PRIVILEGE_WITHDRAWN, "");
        assertTrue(!renewalOffered("yetkisi-alinan"));
        assertNull(renew("yetkisi-alinan"), "yetkisi alınan kurum yeniden başvurmalı");
        assertTrue(ra.isRevoked("yetkisi-alinan"));
        mvc.perform(formLogin("/login").user("yetkisi-alinan").password(password)).andExpect(authenticated());
        mvc.perform(post("/yonetim/yenile").with(csrf()).with(user("ornek-hastane").roles("INSTITUTION"))
                .param("kod", "yetkisi-alinan")).andExpect(status().isForbidden());
    }

    /** İptalden sonra adı başka kurum aldıysa eski kurum yenilenemez: iki kurum aynı adla imzalayamaz. */
    @Test
    void renewalIsRejectedWhenNameWasTaken(CapturedOutput log) throws Exception {
        for (String id : new String[] { "ad-eski", "ad-yeni" }) {
            ra.apply(id, "Adı Alınan Kurum", Algorithm.ECDSA_P256, "X", "x@ad.example");
            ra.confirm(id, code(log, id));
        }
        ra.approve("ad-eski", "test");
        ra.revoke("ad-eski", "test", CRLReason.SUPERSEDED, "");
        ra.approve("ad-yeni", "test");
        assertThrows(IllegalArgumentException.class, () -> ra.renew("ad-eski", "test"));
        assertTrue(ra.isRevoked("ad-eski"));
    }

    private String enroll(CapturedOutput log, String id) throws Exception {
        ra.apply(id, "Kurum " + id, Algorithm.ECDSA_P256, "X", "x@" + id + ".example");
        ra.confirm(id, code(log, id));
        return passwordFrom("/yonetim/onay", id);
    }

    /** Yönetim sayfasında bu kurumun satırında yenileme düğmesi var mı? */
    private boolean renewalOffered(String id) throws Exception {
        String page = mvc.perform(get("/yonetim").with(ADMIN)).andReturn().getResponse().getContentAsString();
        return Pattern.compile("action=\"/yonetim/yenile\">(?:(?!</form>).)*value=\"" + Pattern.quote(id) + "\"",
                Pattern.DOTALL).matcher(page).find();
    }

    private String renew(String id) throws Exception {
        return passwordFrom("/yonetim/yenile", id);
    }

    private String passwordFrom(String path, String id) throws Exception {
        return (String) mvc.perform(post(path).with(csrf()).with(ADMIN).param("kod", id))
                .andExpect(redirectedUrl("/yonetim")).andReturn().getFlashMap().get("yeniParola");
    }

    private byte[] signAs(String id) {
        return signer.sign(generator.generate("ornek-hastane", "saglik-raporu", "SR-2026-0101").pdf(),
                registry.signingIdentity(id));
    }
}
