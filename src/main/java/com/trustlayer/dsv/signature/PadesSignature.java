package com.trustlayer.dsv.signature;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.CRLReason;
import java.security.cert.X509CRL;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Collection;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.function.UnaryOperator;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.DefaultSignedAttributeTableGenerator;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationStore;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampToken;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import com.trustlayer.dsv.ca.CertificateAuthority;
import com.trustlayer.dsv.ca.IptalSebebi;
import com.trustlayer.dsv.common.Certificates;
import com.trustlayer.dsv.common.SigningIdentity;
import com.trustlayer.dsv.tsa.TimestampAuthority;

/**
 * PDF'e ayrık CMS imzası (ETSI.CAdES.detached) gömer ve doğrular (İP-4, FR-6, FR-7).
 * Doğrulama sırası {@link Verdict}'teki gibidir; ilk başarısız kontrol sonucu belirler.
 */
@Component
class PadesSignature implements PdfSigner, PdfVerifier {

    private final CertificateAuthority ca;
    /** İmza değerini alır, DER kodlu damgayı döner. */
    private final UnaryOperator<byte[]> stamper;

    @Autowired
    PadesSignature(CertificateAuthority ca, TimestampAuthority tsa) {
        this(ca, tsa::stamp);
    }

    PadesSignature(CertificateAuthority ca, UnaryOperator<byte[]> stamper) {
        this.ca = ca;
        this.stamper = stamper;
    }

    @Override
    public byte[] sign(byte[] pdf, SigningIdentity identity) {
        try (PDDocument doc = Loader.loadPDF(pdf); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            PDSignature signature = new PDSignature();
            signature.setFilter(PDSignature.FILTER_ADOBE_PPKLITE);
            signature.setSubFilter(PDSignature.SUBFILTER_ETSI_CADES_DETACHED);
            signature.setName(Certificates.commonName(identity.certificate()));
            signature.setSignDate(Calendar.getInstance());
            // PDFBox imzalanacak bayt aralığını (ByteRange) verir, dönen CMS /Contents alanına yazılır.
            doc.addSignature(signature, content -> cms(content.readAllBytes(), identity));
            doc.saveIncremental(out);
            return out.toByteArray();
        } catch (IOException e) {
            throw new IllegalArgumentException("PDF imzalanamadı", e);
        }
    }

    private byte[] cms(byte[] content, SigningIdentity identity) throws IOException {
        try {
            String algorithm = "EC".equals(identity.privateKey().getAlgorithm()) ? "SHA256withECDSA" : "SHA256withRSA";
            // CAdES zorunlu özniteliği: imzalayan sertifikanın özeti imzaya bağlanır (ETSI EN 319 122-1).
            // Yoksa Adobe Acrobat imzalayan sertifikayı "kullanım için geçerli değil" diye reddeder.
            byte[] certHash = MessageDigest.getInstance("SHA-256").digest(identity.certificate().getEncoded());
            Attribute signingCertificate = new Attribute(PKCSObjectIdentifiers.id_aa_signingCertificateV2,
                    new DERSet(new SigningCertificateV2(new ESSCertIDv2(certHash))));
            CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
            gen.addSignerInfoGenerator(new JcaSimpleSignerInfoGeneratorBuilder()
                    .setSignedAttributeGenerator(
                            new DefaultSignedAttributeTableGenerator(new AttributeTable(signingCertificate)))
                    .build(algorithm, identity.privateKey(), identity.certificate()));
            gen.addCertificates(new JcaCertStore(identity.chain()));
            // false: ayrık imza, belge baytları CMS'in içine kopyalanmaz.
            return timestamped(gen.generate(new CMSProcessableByteArray(content), false)).getEncoded(ASN1Encoding.DER);
        } catch (Exception e) {
            throw new IOException("CMS imzası üretilemedi", e);
        }
    }

    /**
     * PAdES B-T: imza değerinin damgası CMS'e eklenir. İmza önce atılmış olmalı, bu yüzden damga imzalı özniteliklere
     * giremez; onu kendi imzası korur.
     */
    private CMSSignedData timestamped(CMSSignedData cms) throws IOException {
        SignerInformation signer = cms.getSignerInfos().getSigners().iterator().next();
        Attribute stamp = new Attribute(PKCSObjectIdentifiers.id_aa_signatureTimeStampToken,
                new DERSet(ASN1Primitive.fromByteArray(stamper.apply(signer.getSignature()))));
        return CMSSignedData.replaceSigners(cms, new SignerInformationStore(
                SignerInformation.replaceUnsignedAttributes(signer, new AttributeTable(stamp))));
    }

    @Override
    public VerificationResult verify(byte[] pdf) {
        try (PDDocument doc = Loader.loadPDF(pdf)) {
            List<PDSignature> signatures = doc.getSignatureDictionaries();
            if (signatures.isEmpty()) {
                return new VerificationResult(Verdict.UNSIGNED, null, null, "Belgede elektronik imza bulunamadı.");
            }
            // Sınır: tek imza varsayılır (sistem belgeyi bir kez imzalar).
            return check(signatures.get(0), pdf);
        } catch (IOException e) {
            return new VerificationResult(Verdict.UNSIGNED, null, null, "Dosya PDF olarak okunamadı.");
        }
    }

    private VerificationResult check(PDSignature signature, byte[] pdf) {
        Kanit k = new Kanit(pdf.length, signature.getByteRange());
        // 2. Belge değişmiş mi?
        int[] range = signature.getByteRange();
        if (range.length != 4 || range[0] != 0 || range[1] > range[2] || (long) range[2] + range[3] != pdf.length) {
            return modified("İmzadan sonra dosyaya veri eklenmiş ya da imza alanı bozulmuş.", k);
        }
        X509Certificate cert;
        Instant signedAt;
        try {
            byte[] contents = gap(pdf, range);
            ASN1InputStream asn1 = new ASN1InputStream(contents);
            // /Contents sabit boyutlu ayrılır, sonu sıfır dolgulu; yalnız ilk ASN.1 nesnesi CMS'tir.
            ContentInfo info = ContentInfo.getInstance(asn1.readObject());
            for (byte b : asn1.readAllBytes()) {
                if (b != 0) {
                    return modified("İmza alanına sonradan veri eklenmiş.", k);
                }
            }
            byte[] signedContent = signature.getSignedContent(pdf);
            CMSSignedData cms = new CMSSignedData(new CMSProcessableByteArray(signedContent), info);
            SignerInformation signer = cms.getSignerInfos().getSigners().iterator().next();
            k.ozetler(signer, signedContent);
            @SuppressWarnings("unchecked")
            Collection<X509CertificateHolder> matches = cms.getCertificates().getMatches(signer.getSID());
            if (matches.isEmpty()) {
                return modified("İmzalayanın sertifikası imzada yok.", k);
            }
            cert = new JcaX509CertificateConverter().getCertificate(matches.iterator().next());
            k.sertifika(cert);
            // Özet (SHA-256) + imza: imzalanan bayt aralığında tek bayt değişse burada düşer.
            // Açık anahtarla kurulur: sertifikayla kurulursa BC süre dolmuşken istisna atar, adım 3'e gelmeden MODIFIED olur.
            if (!signer.verify(new JcaSimpleSignerInfoVerifierBuilder().build(cert.getPublicKey()))) {
                return modified("Belge imzalandıktan sonra değiştirilmiş.", k);
            }
            signedAt = signingTime(signer, signature);
            k.timestamp = timestamp(signer);
        } catch (Exception e) {
            return modified("Belge imzalandıktan sonra değiştirilmiş.", k);
        }
        String signerName = Certificates.commonName(cert);
        // Kanıtlanmış zaman; damga yoksa ya da geçersizse null ve imzalayanın beyanı (signedAt) kullanılır.
        Instant stampedAt = k.timestamp != null && k.timestamp.valid() ? k.timestamp.at() : null;

        // 3. İmzalayana güvenilir mi?
        X509Certificate root = ca.rootCertificate();
        k.root = Certificates.commonName(root);
        try {
            requireIssuedBy(root, cert);
            Instant at = stampedAt != null ? stampedAt : signedAt;
            cert.checkValidity(Date.from(at == null ? Instant.now() : at));
            boolean[] usage = cert.getKeyUsage();
            // Kurum sertifikasında EKU yoktur; TSA'nın anahtarı belge imzalayamaz.
            if (usage != null && !usage[0] || cert.getExtendedKeyUsage() != null) {
                throw new GeneralSecurityException("imza için verilmemiş");
            }
        } catch (GeneralSecurityException e) {
            return new VerificationResult(Verdict.UNTRUSTED, signerName, signedAt,
                    "İmza sağlam ama imzalayanın sertifikası tanınan kök CA'ya bağlanmıyor.", k.evidence());
        }

        // 4. Sertifika iptal edilmiş mi?
        X509CRL crl = ca.currentCrl();
        k.crl(crl, cert);
        if (crl.isRevoked(cert)) {
            String revoked = "İmzalayan kurumun sertifikası iptal edilmiş";
            if (stampedAt == null) {
                return new VerificationResult(Verdict.REVOKED, signerName, signedAt, revoked
                        + "; imzanın iptalden önce atıldığını kanıtlayan zaman damgası yok.", k.evidence());
            }
            // CRL ve damga saniye hassasiyetinde: aynı saniye, iptalden sonra sayılır.
            if (!stampedAt.isBefore(k.revokedAt)) {
                return new VerificationResult(Verdict.REVOKED, signerName, signedAt, revoked
                        + "; imza iptalden önce damgalanmamış.", k.evidence());
            }
            if (!IptalSebebi.oncekiImzalarGecerli(k.revocationReason)) {
                return new VerificationResult(Verdict.REVOKED, signerName, signedAt, revoked
                        + "; bu iptal sebebinde daha önce damgalanmış imzalar da güvenilir sayılmaz.", k.evidence());
            }
            return new VerificationResult(Verdict.VALID, signerName, signedAt, "Belge değiştirilmemiş. Kurumun sertifikası "
                    + "sonradan iptal edilmiş, ama zaman damgası imzanın iptalden önce atıldığını kanıtlıyor.", k.evidence());
        }
        return new VerificationResult(Verdict.VALID, signerName, signedAt,
                "Belge değiştirilmemiş ve tanınan bir kurum tarafından imzalanmış.", k.evidence());
    }

    /** Damga imzasız özniteliktedir, herkes değiştirebilir: bozuk damga belgeyi bozmaz, yalnız zaman kanıtı sayılmaz. */
    private Timestamp timestamp(SignerInformation signer) {
        AttributeTable attrs = signer.getUnsignedAttributes();
        Attribute attr = attrs == null ? null : attrs.get(PKCSObjectIdentifiers.id_aa_signatureTimeStampToken);
        if (attr == null) {
            return null;
        }
        Instant at = null;
        try {
            TimeStampToken token = new TimeStampToken(ContentInfo.getInstance(attr.getAttrValues().getObjectAt(0)));
            at = token.getTimeStampInfo().getGenTime().toInstant();
            byte[] expected = MessageDigest.getInstance("SHA-256").digest(signer.getSignature());
            if (!TSPAlgorithms.SHA256.equals(token.getTimeStampInfo().getMessageImprintAlgOID())
                    || !MessageDigest.isEqual(expected, token.getTimeStampInfo().getMessageImprintDigest())) {
                throw new GeneralSecurityException("damga başka bir imzaya ait");
            }
            @SuppressWarnings("unchecked")
            Collection<X509CertificateHolder> matches = token.getCertificates().getMatches(token.getSID());
            X509CertificateHolder holder = matches.iterator().next();
            // Damganın imzası, sertifikanın damga anındaki geçerliliği ve yalnız timeStamping EKU'su.
            token.validate(new JcaSimpleSignerInfoVerifierBuilder().build(holder));
            X509Certificate cert = new JcaX509CertificateConverter().getCertificate(holder);
            requireIssuedBy(ca.rootCertificate(), cert);
            if (ca.currentCrl().isRevoked(cert)) {
                throw new GeneralSecurityException("TSA sertifikası iptal edilmiş");
            }
            return new Timestamp(at, Certificates.commonName(cert), true);
        } catch (Exception e) {
            return new Timestamp(at, null, false);
        }
    }

    private static void requireIssuedBy(X509Certificate root, X509Certificate cert) throws GeneralSecurityException {
        if (!cert.getIssuerX500Principal().equals(root.getSubjectX500Principal())) {
            throw new GeneralSecurityException("başka bir kökten");
        }
        cert.verify(root.getPublicKey());
    }

    /**
     * İmzanın kapsamadığı tek yer olan ByteRange boşluğu. Tamamı {@code <onaltılık>} biçiminde /Contents değeri olmalı;
     * aksi hâlde boşluğa özet kontrolüne takılmadan başka PDF içeriği konabilir.
     */
    private static byte[] gap(byte[] pdf, int[] range) {
        if (range[2] - range[1] < 2 || pdf[range[1]] != '<' || pdf[range[2] - 1] != '>') {
            throw new IllegalArgumentException("ByteRange boşluğu /Contents ile örtüşmüyor");
        }
        return HexFormat.of().parseHex(
                new String(pdf, range[1] + 1, range[2] - range[1] - 2, StandardCharsets.ISO_8859_1));
    }

    /** CMS'teki imzalı signing-time; yoksa PDF imza sözlüğündeki /M. İmzalayanın beyanıdır, kanıt değil. */
    private static Instant signingTime(SignerInformation signer, PDSignature signature) {
        AttributeTable attrs = signer.getSignedAttributes();
        Attribute time = attrs == null ? null : attrs.get(CMSAttributes.signingTime);
        if (time != null) {
            return Time.getInstance(time.getAttrValues().getObjectAt(0)).getDate().toInstant();
        }
        return signature.getSignDate() == null ? null : signature.getSignDate().toInstant();
    }

    private static VerificationResult modified(String detail, Kanit k) {
        return new VerificationResult(Verdict.MODIFIED, null, null, detail, k.evidence());
    }

    /** Kontroller ilerledikçe doldurulan kanıt; ilk başarısızlıkta o ana kadar toplanan kısım döner. */
    private static final class Kanit {
        private final long fileSize;
        private final List<Long> byteRange;
        private String digestAlgorithm, signedDigest, actualDigest, signatureAlgorithm, key;
        private String subject, issuer, serial, root;
        private Instant notBefore, notAfter, crlIssued, crlNext, revokedAt;
        private CRLReason revocationReason;
        private Timestamp timestamp;

        Kanit(long fileSize, int[] range) {
            this.fileSize = fileSize;
            this.byteRange = range == null ? null : Arrays.stream(range).mapToObj(Long::valueOf).toList();
        }

        void ozetler(SignerInformation signer, byte[] signedContent) throws GeneralSecurityException {
            // Sistem yalnız SHA-256 kullanır (cms()); farklı bir özet algoritması gelirse adı OID olarak gösterilir.
            String oid = signer.getDigestAlgOID();
            boolean sha256 = "2.16.840.1.101.3.4.2.1".equals(oid);
            digestAlgorithm = sha256 ? "SHA-256" : oid;
            AttributeTable attrs = signer.getSignedAttributes();
            Attribute md = attrs == null ? null : attrs.get(CMSAttributes.messageDigest);
            if (md != null) {
                signedDigest = HexFormat.of().formatHex(
                        ASN1OctetString.getInstance(md.getAttrValues().getObjectAt(0)).getOctets());
            }
            if (sha256) {
                actualDigest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(signedContent));
            }
        }

        void sertifika(X509Certificate cert) {
            PublicKey pk = cert.getPublicKey();
            if (pk instanceof RSAPublicKey rsa) {
                key = "RSA " + rsa.getModulus().bitLength() + " bit";
                signatureAlgorithm = "SHA256withRSA";
            } else if (pk instanceof ECPublicKey ec) {
                key = "EC P-" + ec.getParams().getCurve().getField().getFieldSize();
                signatureAlgorithm = "SHA256withECDSA";
            } else {
                key = pk.getAlgorithm();
            }
            subject = Certificates.commonName(cert);
            issuer = cert.getIssuerX500Principal().getName();
            serial = cert.getSerialNumber().toString(16).toUpperCase();
            notBefore = cert.getNotBefore().toInstant();
            notAfter = cert.getNotAfter().toInstant();
        }

        void crl(X509CRL crl, X509Certificate cert) {
            crlIssued = crl.getThisUpdate().toInstant();
            crlNext = crl.getNextUpdate() == null ? null : crl.getNextUpdate().toInstant();
            X509CRLEntry entry = crl.getRevokedCertificate(cert);
            if (entry != null) {
                revokedAt = entry.getRevocationDate().toInstant();
                // Sebep uzantısı CRL girdisinde isteğe bağlıdır (RFC 5280 §5.3.1); yoksa "belirtilmedi".
                revocationReason = entry.getRevocationReason() == null ? CRLReason.UNSPECIFIED : entry.getRevocationReason();
            }
        }

        Evidence evidence() {
            return new Evidence(fileSize, byteRange, digestAlgorithm, signedDigest, actualDigest, signatureAlgorithm,
                    key, subject, issuer, serial, notBefore, notAfter, root, crlIssued, crlNext, revokedAt,
                    revocationReason, timestamp);
        }
    }
}
