package com.trustlayer.dsv.ra;

import java.io.IOException;
import java.io.Reader;
import java.io.UncheckedIOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.cert.CRLReason;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.text.Normalizer;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.MailException;
import org.springframework.stereotype.Component;

import com.trustlayer.dsv.ca.CertificateAuthority;
import com.trustlayer.dsv.ca.IptalSebebi;
import com.trustlayer.dsv.common.Algorithm;
import com.trustlayer.dsv.common.Certificates;
import com.trustlayer.dsv.institution.AnahtarIstegi;
import com.trustlayer.dsv.institution.Institution;
import com.trustlayer.dsv.institution.InstitutionRegistry;
import com.trustlayer.dsv.ra.Application.Status;

/**
 * Kayıt otoritesi (K11): kurumun kimliğini doğrulayan ve başvuruyu onaylayan rol. Sertifikayı CA imzalar;
 * RA yalnız onaylanmış başvuru için {@link InstitutionRegistry#enroll} çağırır.
 * Akış: başvuru → e-posta kodu (bant dışı doğrulama) → CA yöneticisi onayı → kayıt. Her adım denetim kaydına yazılır.
 */
@Component
public class RegistrationAuthority {

    private static final Logger log = LoggerFactory.getLogger(RegistrationAuthority.class);

    private static final Pattern ID = Pattern.compile("[a-z0-9-]{3,40}");
    private static final Pattern EMAIL = Pattern.compile("[^@\\s]+@[^@\\s]+\\.[^@\\s]+");
    static final Duration CODE_VALIDITY = Duration.ofMinutes(15);
    static final int MAX_ATTEMPTS = 5;

    private final InstitutionRegistry registry;
    private final CertificateAuthority ca;
    private final AuditLog audit;
    private final VerificationCodeSender codeSender;
    private final Path dir;
    private final SecureRandom random = new SecureRandom();

    RegistrationAuthority(InstitutionRegistry registry, CertificateAuthority ca, AuditLog audit,
            VerificationCodeSender codeSender, @Value("${dsv.runtime-dir}") Path runtimeDir) {
        this.registry = registry;
        this.ca = ca;
        this.audit = audit;
        this.codeSender = codeSender;
        this.dir = runtimeDir.resolve("ra").resolve("basvurular");
    }

    /** Başvuruyu kaydeder ve kurumsal e-postaya tek kullanımlık kod gönderir. */
    public synchronized Application apply(String id, String displayName, Algorithm algorithm, String contactName,
            String email) {
        return apply(id, displayName, algorithm, contactName, email, "");
    }

    /** @param csr anahtarını kendi üreten kurumun PEM sertifika isteği; boşsa anahtar onayda sunucuda üretilir */
    public synchronized Application apply(String id, String displayName, Algorithm algorithm, String contactName,
            String email, String csr) {
        csr = trim(csr);
        id = trim(id);
        displayName = trim(displayName);
        contactName = trim(contactName);
        email = trim(email);
        if (!ID.matcher(id).matches()) {
            throw new IllegalArgumentException("Kısa kod 3-40 karakter olmalı: küçük harf, rakam, tire.");
        }
        if (displayName.length() < 3 || displayName.length() > 100) {
            throw new IllegalArgumentException("Kurum adı 3-100 karakter olmalı.");
        }
        if (contactName.isEmpty() || contactName.length() > 100) {
            throw new IllegalArgumentException("Yetkili kişi adı gerekli.");
        }
        if (!EMAIL.matcher(email).matches() || email.length() > 200) {
            throw new IllegalArgumentException("Geçerli bir kurumsal e-posta adresi girin.");
        }
        if (!csr.isEmpty()) {
            PKCS10CertificationRequest request = AnahtarIstegi.parse(csr);
            registry.requireUnusedKey(request);
            algorithm = AnahtarIstegi.algorithmOf(AnahtarIstegi.publicKey(request));
        }
        if (algorithm == null) {
            throw new IllegalArgumentException("Algoritma seçin.");
        }
        final String newId = id;
        if (registry.all().stream().map(Institution::id).anyMatch(newId::equals)) {
            throw new IllegalArgumentException("Bu kısa kodla kayıtlı bir kurum zaten var: " + id);
        }
        requireUniqueName(displayName);
        Stored existing = load(id);
        if (existing != null && existing.app.status() != Status.REDDEDILDI) {
            throw new IllegalArgumentException("Bu kısa kodla açık bir başvuru zaten var: " + id);
        }

        Application app = new Application(id, displayName, algorithm, contactName, email, Status.KOD_BEKLIYOR,
                Instant.now(), "", csr);
        String oneTimeCode = String.format("%06d", random.nextInt(1_000_000));
        // Önce gönderilir, sonra kaydedilir: SMTP hatasında kodu kimseye ulaşmamış bir "açık başvuru" kalıp aynı
        // kısa kodla yeniden başvuruyu engellemesin. Metot synchronized olduğu için kod kayıttan önce onaylanamaz.
        try {
            codeSender.send(email, id, oneTimeCode);
        } catch (MailException e) {
            log.warn("Doğrulama e-postası gönderilemedi (başvuru {}): {}", id, e.getMessage());
            throw new IllegalArgumentException(
                    "Doğrulama e-postası gönderilemedi. E-posta adresini kontrol edip yeniden deneyin.");
        }
        save(new Stored(app, hash(oneTimeCode), Instant.now().plus(CODE_VALIDITY), 0));
        audit.record("başvuran <" + email + ">", "BASVURU", id, displayName + ", " + algorithm
                + (app.ownKey() ? ", anahtar kurumda" : ""));
        return app;
    }

    /** Kurum e-postadaki kodu girer: adresi kontrol ettiğini kanıtlar (ACME'deki challenge'ın kurum hâli). */
    public synchronized Application confirm(String id, String code) {
        Stored s = require(trim(id));
        if (s.app.status() != Status.KOD_BEKLIYOR) {
            throw new IllegalArgumentException("Bu başvuru kod beklemiyor.");
        }
        if (Instant.now().isAfter(s.codeExpires)) {
            throw new IllegalArgumentException("Kodun süresi doldu; yeniden başvurun.");
        }
        if (!MessageDigest.isEqual(s.codeHash.getBytes(StandardCharsets.US_ASCII),
                hash(trim(code)).getBytes(StandardCharsets.US_ASCII))) {
            int attempts = s.attempts + 1;
            if (attempts >= MAX_ATTEMPTS) {
                save(new Stored(s.app.with(Status.REDDEDILDI, "Çok fazla hatalı kod denemesi."), s.codeHash,
                        s.codeExpires, attempts));
                audit.record("başvuran <" + s.app.email() + ">", "KOD_KILITLENDI", s.app.id(), attempts + " hatalı deneme");
                throw new IllegalArgumentException("Çok fazla hatalı deneme; başvuru kapatıldı.");
            }
            save(new Stored(s.app, s.codeHash, s.codeExpires, attempts));
            throw new IllegalArgumentException("Kod hatalı. Kalan deneme: " + (MAX_ATTEMPTS - attempts));
        }
        Application confirmed = s.app.with(Status.ONAY_BEKLIYOR, "");
        save(new Stored(confirmed, "", s.codeExpires, s.attempts));
        audit.record("başvuran <" + s.app.email() + ">", "EPOSTA_DOGRULANDI", s.app.id(), "");
        return confirmed;
    }

    /** CA yöneticisi onaylar: CA, kurumun yüklediği ya da sunucuda üretilen anahtarın CSR'ını imzalar (K4). */
    public synchronized Application approve(String id, String actor) {
        Stored s = require(id);
        if (s.app.status() != Status.ONAY_BEKLIYOR) {
            throw new IllegalArgumentException("Yalnız e-postası doğrulanmış başvuru onaylanabilir.");
        }
        // Başvurudan sonra aynı adla başka bir kurum onaylanmış olabilir.
        requireUniqueName(s.app.displayName());
        if (s.app.ownKey()) {
            registry.enroll(s.app.id(), s.app.displayName(), AnahtarIstegi.parse(s.app.csr()));
        } else {
            registry.enroll(s.app.id(), s.app.displayName(), s.app.algorithm());
        }
        Application approved = s.app.with(Status.ONAYLANDI, "");
        save(new Stored(approved, "", s.codeExpires, s.attempts));
        audit.record(actor, "ONAY", id, "sertifika verildi, " + s.app.algorithm());
        return approved;
    }

    public synchronized Application reject(String id, String actor, String reason) {
        Stored s = require(id);
        if (s.app.status() == Status.ONAYLANDI || s.app.status() == Status.REDDEDILDI) {
            throw new IllegalArgumentException("Başvuru zaten sonuçlanmış.");
        }
        Application rejected = s.app.with(Status.REDDEDILDI, trim(reason));
        save(new Stored(rejected, "", s.codeExpires, s.attempts));
        audit.record(actor, "RED", id, trim(reason));
        return rejected;
    }

    /** Kurum sertifikasını iptal eder; iptalden önce damgalandığı kanıtlanamayan belgeleri REVOKED olur (UC-3). */
    public synchronized void revoke(String institutionId, String actor, CRLReason sebep, String reason) {
        if (!IptalSebebi.SECENEKLER.contains(sebep)) {
            throw new IllegalArgumentException("Geçersiz iptal sebebi: " + sebep);
        }
        X509Certificate cert = registry.certificate(institutionId);
        if (ca.currentCrl().isRevoked(cert)) {
            throw new IllegalArgumentException("Sertifika zaten iptal edilmiş: " + institutionId);
        }
        ca.revoke(cert.getSerialNumber(), sebep);
        audit.record(actor, "IPTAL", institutionId, "seri " + cert.getSerialNumber().toString(16) + ", "
                + IptalSebebi.etiket(sebep) + (trim(reason).isEmpty() ? "" : ", " + trim(reason)));
    }

    /**
     * İptal edilmiş kurum sertifikasının yerine, aynı kısa kod ve adla yenisini verir. Yalnız kurumun yetkisi sürüyorsa
     * ({@link IptalSebebi#yenilenebilir}); diğer sebeplerde kurum yeni başvuruyla yeniden doğrulanır.
     */
    public synchronized void renew(String institutionId, String actor) {
        renew(institutionId, actor, "");
    }

    /** @param csr anahtarını kendi üreten kurumun yeni anahtarı için PEM istek; sunucudaki anahtarda boş */
    public synchronized void renew(String institutionId, String actor, String csr) {
        if (!canRenew(institutionId)) {
            throw new IllegalArgumentException("Yeni sertifika yalnız \"" + IptalSebebi.etiket(CRLReason.KEY_COMPROMISE)
                    + "\" ya da \"" + IptalSebebi.etiket(CRLReason.SUPERSEDED) + "\" sebebiyle iptalden sonra verilir: "
                    + institutionId);
        }
        X509Certificate old = registry.certificate(institutionId);
        // İptalden sonra ad boşa çıkmış, başka bir kurum almış olabilir.
        requireUniqueName(Certificates.commonName(old));
        if (registry.holdsKey(institutionId)) {
            registry.renew(institutionId);
        } else if (trim(csr).isEmpty()) {
            throw new IllegalArgumentException("Bu kurum anahtarını kendi üretiyor; yeni sertifika isteğini (.csr) yükleyin.");
        } else {
            registry.renew(institutionId, AnahtarIstegi.parse(trim(csr)));
        }
        X509Certificate cert = registry.certificate(institutionId);
        audit.record(actor, "YENILEME", institutionId, "seri " + old.getSerialNumber().toString(16) + " yerine "
                + cert.getSerialNumber().toString(16));
    }

    public boolean canRenew(String institutionId) {
        X509CRLEntry entry = ca.currentCrl().getRevokedCertificate(registry.certificate(institutionId));
        return entry != null && IptalSebebi.yenilenebilir(entry.getRevocationReason());
    }

    public boolean isRevoked(String institutionId) {
        return ca.currentCrl().isRevoked(registry.certificate(institutionId));
    }

    /** En yeni başta. */
    public synchronized List<Application> applications() {
        if (!Files.isDirectory(dir)) {
            return List.of();
        }
        try (Stream<Path> files = Files.list(dir)) {
            return files.filter(p -> p.toString().endsWith(".properties"))
                    .map(p -> load(p.getFileName().toString().replace(".properties", "")).app)
                    .sorted(Comparator.comparing(Application::createdAt).reversed())
                    .toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Doğrulama sayfası imzalayanı adıyla gösterir; aynı adlı ikinci kurum birincinin yerine geçebilirdi.
     * Sertifikası iptal edilmiş kurumun adı serbesttir: kurum yeni kısa kodla yeniden başvurabilsin.
     */
    private void requireUniqueName(String displayName) {
        String name = normalized(displayName);
        if (registry.all().stream().anyMatch(i -> normalized(i.displayName()).equals(name) && !isRevoked(i.id()))) {
            throw new IllegalArgumentException("Bu adla kayıtlı bir kurum zaten var: " + displayName);
        }
    }

    /** Büyük/küçük harf, boşluk ve ı/i farkı ayrı ad sayılmaz. */
    private static String normalized(String name) {
        return Normalizer.normalize(name, Normalizer.Form.NFKC).strip().replaceAll("\\s+", " ")
                .toLowerCase(Locale.forLanguageTag("tr")).replace('ı', 'i');
    }

    private record Stored(Application app, String codeHash, Instant codeExpires, int attempts) {
    }

    private Stored require(String id) {
        Stored s = ID.matcher(id).matches() ? load(id) : null;
        if (s == null) {
            throw new IllegalArgumentException("Başvuru bulunamadı: " + id);
        }
        return s;
    }

    private Stored load(String id) {
        Path file = dir.resolve(id + ".properties");
        if (!Files.exists(file)) {
            return null;
        }
        Properties p = new Properties();
        try (Reader in = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            p.load(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        Application app = new Application(id, p.getProperty("ad"), Algorithm.valueOf(p.getProperty("algoritma")),
                p.getProperty("yetkili"), p.getProperty("eposta"), Status.valueOf(p.getProperty("durum")),
                Instant.parse(p.getProperty("olusturma")), p.getProperty("not", ""),
                p.getProperty("csr", ""));
        return new Stored(app, p.getProperty("kod-ozeti", ""), Instant.parse(p.getProperty("kod-son")),
                Integer.parseInt(p.getProperty("deneme", "0")));
    }

    private void save(Stored s) {
        Properties p = new Properties();
        p.setProperty("ad", s.app.displayName());
        p.setProperty("algoritma", s.app.algorithm().name());
        p.setProperty("yetkili", s.app.contactName());
        p.setProperty("eposta", s.app.email());
        p.setProperty("durum", s.app.status().name());
        p.setProperty("olusturma", s.app.createdAt().toString());
        p.setProperty("not", s.app.note());
        p.setProperty("csr", s.app.csr());
        p.setProperty("kod-ozeti", s.codeHash);
        p.setProperty("kod-son", s.codeExpires.toString());
        p.setProperty("deneme", Integer.toString(s.attempts));
        try {
            Files.createDirectories(dir);
            try (Writer out = Files.newBufferedWriter(dir.resolve(s.app.id() + ".properties"), StandardCharsets.UTF_8)) {
                p.store(out, null);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static String hash(String code) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(code.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String trim(String s) {
        return s == null ? "" : s.trim();
    }
}
