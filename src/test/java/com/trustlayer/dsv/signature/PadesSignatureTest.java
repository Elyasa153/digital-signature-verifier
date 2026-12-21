package com.trustlayer.dsv.signature;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.CRLReason;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationStore;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import com.trustlayer.dsv.ca.CertificateAuthority;
import com.trustlayer.dsv.common.Algorithm;
import com.trustlayer.dsv.common.SigningIdentity;
import com.trustlayer.dsv.institution.InstitutionRegistry;

@SpringBootTest
class PadesSignatureTest {

    private static final String PASSWORD = "test-parola";

    @TempDir
    static Path runtime;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("dsv.runtime-dir", runtime::toString);
        r.add("dsv.keystore-password", () -> PASSWORD);
    }

    @Autowired
    PdfSigner signer;

    @Autowired
    PdfVerifier verifier;

    @Autowired
    InstitutionRegistry registry;

    @Autowired
    CertificateAuthority ca;

    /** TS-05 / TS-06: üç algoritmayla imzalanan belge VALID; imzalayan sertifikadan okunur. */
    @ParameterizedTest
    @EnumSource(Algorithm.class)
    void signedPdfIsValid(Algorithm algorithm) throws Exception {
        String id = "imza-" + algorithm.name().toLowerCase().replace('_', '-');
        registry.enroll(id, "Kurum " + algorithm, algorithm);
        byte[] signed = signer.sign(samplePdf(), registry.signingIdentity(id));

        VerificationResult r = verifier.verify(signed);
        assertEquals(Verdict.VALID, r.verdict(), r.detail());
        assertEquals("Kurum " + algorithm, r.signer());
        assertNotNull(r.signedAt());
        Evidence e = r.evidence();
        assertNotNull(e, "kanıt yok");
        assertEquals(signed.length, e.fileSize());
        assertTrue(e.hasByteRange());
        assertEquals(0, e.uncoveredTail());
        assertEquals("SHA-256", e.digestAlgorithm());
        assertEquals(64, e.signedDigest().length());
        assertTrue(e.digestsMatch(), "imzalı özet ile hesaplanan özet aynı olmalı");
        assertNotNull(e.key());
        assertNotNull(e.serial());
        assertNotNull(e.root());
        assertNotNull(e.crlIssued());
        try (PDDocument doc = Loader.loadPDF(signed)) {
            PDSignature sig = doc.getSignatureDictionaries().get(0);
            assertEquals(PDSignature.SUBFILTER_ETSI_CADES_DETACHED.getName(), sig.getSubFilter());
        }
    }

    /**
     * CAdES imzası signing-certificate-v2 taşır: imzalayan sertifikanın SHA-256 özeti (ETSI EN 319 122-1).
     * Bu öznitelik yokken Adobe Acrobat imzalayan sertifikayı "kullanım için geçerli değil" diye reddetti.
     */
    @Test
    void signatureCarriesSigningCertificateV2() throws Exception {
        SigningIdentity identity = registry.signingIdentity("ornek-hastane");
        byte[] signed = signer.sign(samplePdf(), identity);

        byte[] contents;
        try (PDDocument doc = Loader.loadPDF(signed)) {
            contents = doc.getSignatureDictionaries().get(0).getContents();
        }
        ContentInfo info = ContentInfo.getInstance(new ASN1InputStream(contents).readObject());
        SignerInformation signerInfo = new CMSSignedData(info).getSignerInfos().getSigners().iterator().next();
        Attribute attr = signerInfo.getSignedAttributes().get(PKCSObjectIdentifiers.id_aa_signingCertificateV2);
        assertNotNull(attr, "signing-certificate-v2 yok");

        ESSCertIDv2 id = SigningCertificateV2.getInstance(attr.getAttrValues().getObjectAt(0)).getCerts()[0];
        byte[] expected = MessageDigest.getInstance("SHA-256").digest(identity.certificate().getEncoded());
        assertArrayEquals(expected, id.getCertHash());
    }

    /** TS-07: imzalanan aralıkta, içerik akışında tek bayt değişirse MODIFIED (özet kontrolü). */
    @Test
    void singleByteChangeInContentIsModified() throws Exception {
        byte[] signed = signedByDemo();
        byte[] tampered = signed.clone();
        int i = indexOf(signed, "stream".getBytes(StandardCharsets.US_ASCII)) + 20;
        tampered[i] ^= 0x01;

        VerificationResult r = verifier.verify(tampered);
        assertEquals(Verdict.MODIFIED, r.verdict(), r.detail());
        // Kanıt: imzaya kayıtlı özet ile dosyanın şimdiki özeti ayrışır.
        Evidence e = r.evidence();
        assertNotNull(e);
        assertEquals(64, e.signedDigest().length());
        assertEquals(64, e.actualDigest().length());
        assertTrue(!e.digestsMatch(), "değiştirilmiş belgede özetler farklı olmalı");
    }

    /** TS-08B: imzadan sonra dosyanın sonuna veri eklenirse MODIFIED (ByteRange kapsamı). */
    @Test
    void appendedBytesAreModified() throws Exception {
        byte[] signed = signedByDemo();
        byte[] appended = Arrays.copyOf(signed, signed.length + 16);
        System.arraycopy("%eklenmis-veri%\n".getBytes(StandardCharsets.US_ASCII), 0, appended, signed.length, 16);

        assertEquals(Verdict.MODIFIED, verifier.verify(appended).verdict());
    }

    /** İmzadan sonra PDF'e yeni sürüm (sayfa) eklenmesi de MODIFIED. */
    @Test
    void incrementalUpdateAfterSigningIsModified() throws Exception {
        byte[] signed = signedByDemo();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (PDDocument doc = Loader.loadPDF(signed)) {
            doc.addPage(new PDPage());
            doc.getPages().getCOSObject().setNeedToBeUpdated(true);
            doc.saveIncremental(out);
        }
        assertEquals(Verdict.MODIFIED, verifier.verify(out.toByteArray()).verdict());
    }

    /** İmzanın kendisi (/Contents) bozulursa MODIFIED. */
    @Test
    void corruptedSignatureIsModified() throws Exception {
        byte[] signed = signedByDemo();
        int[] range;
        try (PDDocument doc = Loader.loadPDF(signed)) {
            range = doc.getSignatureDictionaries().get(0).getByteRange();
        }
        byte[] tampered = signed.clone();
        int i = range[1] + 200; // /Contents <...> onaltılık imza alanının içi
        tampered[i] = (byte) (tampered[i] == '0' ? '1' : '0');

        assertEquals(Verdict.MODIFIED, verifier.verify(tampered).verdict());
    }

    /** Özetin kapsamadığı /Contents boşluğuna veri saklanamaz: ne sıfır dolguya ne de erken kapatılan alanın arkasına. */
    @Test
    void dataHiddenInSignatureGapIsModified() throws Exception {
        byte[] signed = signedByDemo();
        int[] range;
        try (PDDocument doc = Loader.loadPDF(signed)) {
            range = doc.getSignatureDictionaries().get(0).getByteRange();
        }
        byte[] padding = signed.clone();
        padding[range[2] - 100] = 'A';
        assertEquals(Verdict.MODIFIED, verifier.verify(padding).verdict());

        byte[] entry = signed.clone();
        byte[] injected = ">/Reason(SAHTE)".getBytes(StandardCharsets.US_ASCII);
        Arrays.fill(entry, range[2] - 101, range[2], (byte) ' ');
        System.arraycopy(injected, 0, entry, range[2] - 101, injected.length);
        try (PDDocument doc = Loader.loadPDF(entry)) {
            assertEquals("SAHTE", doc.getSignatureDictionaries().get(0).getReason());
        }
        assertEquals(Verdict.MODIFIED, verifier.verify(entry).verdict());
    }

    /** Bizim köke bağlanmayan imza UNTRUSTED; kökün adını taklit eden sahte kök de. */
    @Test
    void signatureFromForeignRootIsUntrusted() throws Exception {
        KeyPair pair = ec();
        String rootName = ca.rootCertificate().getSubjectX500Principal().getName();
        for (String issuer : List.of("CN=Sahte Kök, C=TR", rootName)) {
            X509Certificate cert = certificate("CN=Sahte Kurum, C=TR", issuer, pair);
            byte[] signed = signer.sign(samplePdf(), new SigningIdentity("sahte", pair.getPrivate(), List.of(cert)));

            VerificationResult r = verifier.verify(signed);
            assertEquals(Verdict.UNTRUSTED, r.verdict(), issuer);
            assertEquals("Sahte Kurum", r.signer());
        }
    }

    /** İmza, tanınan TSA'nın damgasını taşır (PAdES B-T). */
    @Test
    void signatureIsTimestamped() throws Exception {
        Instant before = Instant.now().minusSeconds(1);
        Timestamp stamp = verifier.verify(signedByDemo()).evidence().timestamp();
        assertTrue(stamp.valid());
        assertEquals("TrustLayer Zaman Damgası", stamp.authority());
        assertTrue(stamp.at().isAfter(before) && !stamp.at().isAfter(Instant.now()), "damga anı: " + stamp.at());
    }

    /** TS-08: iptalden önce damgalanan belge geçerli kalır; iptalden sonra damgalanan ve damgası sökülen REVOKED. */
    @Test
    void timestampBeforeRevocationKeepsDocumentValid() throws Exception {
        SigningIdentity identity = enroll("devreden-kurum");
        byte[] before = signer.sign(samplePdf(), identity);
        Thread.sleep(1100); // CRL ve damga saniye hassasiyetinde
        ca.revoke(identity.certificate().getSerialNumber(), CRLReason.CESSATION_OF_OPERATION);

        VerificationResult r = verifier.verify(before);
        assertEquals(Verdict.VALID, r.verdict(), r.detail());
        // Kanıt: iptal anı ve sebebi CRL girdisinden gelir.
        assertNotNull(r.evidence().revokedAt());
        assertEquals("Kurum faaliyetini durdurdu", r.evidence().revocationReasonLabel());
        assertEquals(5, r.evidence().revocationReasonCode());

        assertEquals(Verdict.REVOKED, verifier.verify(signer.sign(samplePdf(), identity)).verdict());
        assertEquals(Verdict.REVOKED, verifier.verify(withTimestamp(before, null)).verdict());
    }

    /** Anahtar çalındıysa çalınma anı bilinmez: iptalden önceki damga da belgeyi kurtarmaz. */
    @Test
    void keyCompromiseRevokesEarlierSignaturesToo() throws Exception {
        SigningIdentity identity = enroll("calinan-kurum");
        byte[] signed = signer.sign(samplePdf(), identity);
        assertEquals(Verdict.VALID, verifier.verify(signed).verdict());
        Thread.sleep(1100);
        ca.revoke(identity.certificate().getSerialNumber(), CRLReason.KEY_COMPROMISE);

        VerificationResult r = verifier.verify(signed);
        assertEquals(Verdict.REVOKED, r.verdict());
        assertTrue(r.evidence().timestamp().at().isBefore(r.evidence().revokedAt()));
    }

    /** Bozulan ya da başka imzadan taşınan damga zaman kanıtı sayılmaz; iptal edilmiş kurumun belgesini kurtaramaz. */
    @Test
    void brokenOrForeignTimestampIsNoProof() throws Exception {
        SigningIdentity identity = enroll("damga-kurumu");
        byte[] signed = signer.sign(samplePdf(), identity);
        byte[] broken = timestampOf(signed);
        broken[broken.length - 1] ^= 0x01; // TSA imzasının son baytı
        byte[] foreign = timestampOf(signer.sign(samplePdf(), identity));
        Thread.sleep(1100);

        for (byte[] token : List.of(broken, foreign)) {
            VerificationResult r = verifier.verify(withTimestamp(signed, token));
            assertEquals(Verdict.VALID, r.verdict(), "belge değişmedi");
            assertTrue(!r.evidence().timestamp().valid());
        }
        ca.revoke(identity.certificate().getSerialNumber(), CRLReason.SUPERSEDED);
        assertEquals(Verdict.VALID, verifier.verify(signed).verdict());
        for (byte[] token : List.of(broken, foreign)) {
            assertEquals(Verdict.REVOKED, verifier.verify(withTimestamp(signed, token)).verdict());
        }
    }

    /** Kökün verdiği TSA anahtarı belge imzalayamaz. */
    @Test
    void timestampingCertificateCannotSignDocuments() throws Exception {
        KeyPair pair = ec();
        X509Certificate cert = ca.issueTimestamping(new JcaPKCS10CertificationRequestBuilder(new X500Name("CN=TSA"),
                pair.getPublic()).build(new JcaContentSignerBuilder("SHA256withECDSA").build(pair.getPrivate())));
        byte[] signed = signer.sign(samplePdf(), new SigningIdentity("tsa", pair.getPrivate(), List.of(cert)));
        assertEquals(Verdict.UNTRUSTED, verifier.verify(signed).verdict());
    }

    private SigningIdentity enroll(String id) {
        registry.enroll(id, id, Algorithm.ECDSA_P256);
        return registry.signingIdentity(id);
    }

    private static CMSSignedData cms(byte[] signed) throws Exception {
        try (PDDocument doc = Loader.loadPDF(signed)) {
            byte[] contents = doc.getSignatureDictionaries().get(0).getContents();
            return new CMSSignedData(ContentInfo.getInstance(new ASN1InputStream(contents).readObject()));
        }
    }

    private static byte[] timestampOf(byte[] signed) throws Exception {
        return cms(signed).getSignerInfos().getSigners().iterator().next().getUnsignedAttributes()
                .get(PKCSObjectIdentifiers.id_aa_signatureTimeStampToken).getAttrValues().getObjectAt(0)
                .toASN1Primitive().getEncoded();
    }

    /** İmzaya dokunmadan damgayı değiştirir ({@code token} null ise söker); boşluk imzasız olduğu için özet tutar. */
    private static byte[] withTimestamp(byte[] signed, byte[] token) throws Exception {
        CMSSignedData cms = cms(signed);
        AttributeTable attrs = token == null ? null : new AttributeTable(new Attribute(
                PKCSObjectIdentifiers.id_aa_signatureTimeStampToken, new DERSet(ASN1Primitive.fromByteArray(token))));
        SignerInformation signerInfo = cms.getSignerInfos().getSigners().iterator().next();
        byte[] der = CMSSignedData.replaceSigners(cms, new SignerInformationStore(
                SignerInformation.replaceUnsignedAttributes(signerInfo, attrs))).getEncoded("DER");
        byte[] result = signed.clone();
        try (PDDocument doc = Loader.loadPDF(signed)) {
            int[] range = doc.getSignatureDictionaries().get(0).getByteRange();
            Arrays.fill(result, range[1] + 1, range[2] - 1, (byte) '0');
            byte[] hex = HexFormat.of().formatHex(der).getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(hex, 0, result, range[1] + 1, hex.length);
        }
        return result;
    }

    /** Bizim kökün verdiği ama imza anında süresi dolmuş sertifika UNTRUSTED. */
    @Test
    void expiredCertificateIsUntrusted() throws Exception {
        Instant now = Instant.now();
        assertEquals(Verdict.VALID, signWithRootIssued(now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(30)),
                KeyUsage.digitalSignature).verdict());

        VerificationResult r = signWithRootIssued(now.minus(Duration.ofDays(60)), now.minus(Duration.ofDays(30)),
                KeyUsage.digitalSignature);
        assertEquals(Verdict.UNTRUSTED, r.verdict(), r.detail());
    }

    /** Bizim kökün verdiği ama imza için değil yalnız sertifika imzalamak için verilen anahtar UNTRUSTED. */
    @Test
    void certificateWithoutDigitalSignatureUsageIsUntrusted() throws Exception {
        Instant now = Instant.now();
        VerificationResult r = signWithRootIssued(now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(30)),
                KeyUsage.keyCertSign);
        assertEquals(Verdict.UNTRUSTED, r.verdict(), r.detail());
    }

    @Test
    void unsignedOrNotPdfIsUnsigned() throws Exception {
        assertEquals(Verdict.UNSIGNED, verifier.verify(samplePdf()).verdict());
        assertEquals(Verdict.UNSIGNED, verifier.verify("pdf değil".getBytes(StandardCharsets.UTF_8)).verdict());
        assertEquals(Verdict.UNSIGNED, verifier.verify(new byte[0]).verdict());
    }

    private byte[] signedByDemo() throws Exception {
        return signer.sign(samplePdf(), registry.signingIdentity("ornek-hastane"));
    }

    /** Kökün anahtarı diskten okunur; süre ve anahtar kullanımı CA'nın sabitlerini atlayıp testte seçilir. */
    private VerificationResult signWithRootIssued(Instant notBefore, Instant notAfter, int keyUsage) throws Exception {
        X509Certificate root = ca.rootCertificate(); // root.p12 diskte olsun
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(runtime.resolve("ca/root.p12"))) {
            ks.load(in, PASSWORD.toCharArray());
        }
        PrivateKey rootKey = (PrivateKey) ks.getKey("root", PASSWORD.toCharArray());

        KeyPair pair = ec();
        var builder = new JcaX509v3CertificateBuilder(root, BigInteger.valueOf(System.nanoTime()),
                Date.from(notBefore), Date.from(notAfter), new X500Name("CN=Deneme Kurumu, C=TR"), pair.getPublic());
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsage));
        X509Certificate cert = new JcaX509CertificateConverter()
                .getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(rootKey)));

        byte[] signed = signer.sign(samplePdf(), new SigningIdentity("deneme", pair.getPrivate(), List.of(cert, root)));
        return verifier.verify(signed);
    }

    static byte[] samplePdf() throws Exception {
        try (PDDocument doc = new PDDocument(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            PDPage page = new PDPage();
            doc.addPage(page);
            try (var cs = new org.apache.pdfbox.pdmodel.PDPageContentStream(doc, page)) {
                cs.addRect(50, 50, 200, 200);
                cs.fill();
            }
            doc.save(out);
            return out.toByteArray();
        }
    }

    static KeyPair ec() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        return gen.generateKeyPair();
    }

    /** {@code issuer} adını taşıyan ama kendi anahtarıyla imzalanmış sertifika. */
    static X509Certificate certificate(String subject, String issuer, KeyPair pair) throws Exception {
        Instant now = Instant.now();
        var builder = new JcaX509v3CertificateBuilder(new X500Name(issuer), BigInteger.valueOf(now.toEpochMilli()),
                Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(30))),
                new X500Name(subject), pair.getPublic());
        return new JcaX509CertificateConverter()
                .getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(pair.getPrivate())));
    }

    static int indexOf(byte[] data, byte[] pattern) {
        outer:
        for (int i = 0; i <= data.length - pattern.length; i++) {
            for (int j = 0; j < pattern.length; j++) {
                if (data[i + j] != pattern[j]) {
                    continue outer;
                }
            }
            return i;
        }
        throw new IllegalArgumentException("bulunamadı");
    }
}
