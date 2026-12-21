package com.trustlayer.dsv.tsa;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TSPException;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.trustlayer.dsv.ca.CertificateAuthority;

/**
 * Anahtarı {@code <runtime>/tsa/tsa.p12} içinde; sertifikası kök CA'dan, yalnız zaman damgası için.
 * Sınır: CA ile aynı sunucuda çalışır; sunucuyu ele geçiren geçmiş tarihli damga üretebilir. Gerçek kullanımda TSA ayrı
 * bir kuruluştur.
 */
@Component
class BouncyCastleTimestampAuthority implements TimestampAuthority {

    /** Damga politikası (RFC 3161 zorunlu alan). UUID'den türetilmiş OID: kayıt gerektirmez, başkasınınkiyle çakışmaz. */
    private static final ASN1ObjectIdentifier POLICY =
            new ASN1ObjectIdentifier("2.25.267914785391204675133847901263577240915");
    private static final X500Name SUBJECT = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.C, "TR")
            .addRDN(BCStyle.O, "TrustLayer").addRDN(BCStyle.CN, "TrustLayer Zaman Damgası").build();
    private static final Set<ASN1ObjectIdentifier> ACCEPTED =
            Set.of(TSPAlgorithms.SHA256, TSPAlgorithms.SHA384, TSPAlgorithms.SHA512);
    private static final String ALIAS = "tsa";
    private static final Duration RENEW_BEFORE = Duration.ofDays(30);

    private final CertificateAuthority ca;
    private final Path file;
    private final char[] password;
    private final SecureRandom random = new SecureRandom();

    private PrivateKey key;
    private X509Certificate certificate;

    BouncyCastleTimestampAuthority(CertificateAuthority ca, @Value("${dsv.runtime-dir}") Path runtimeDir,
            @Value("${dsv.keystore-password}") String password) {
        this.ca = ca;
        this.file = runtimeDir.resolve("tsa").resolve("tsa.p12");
        this.password = password.toCharArray();
    }

    @Override
    public byte[] respond(byte[] request) {
        try {
            return response(request).getEncoded();
        } catch (IOException e) {
            throw new IllegalStateException("Zaman damgası yanıtı üretilemedi", e);
        }
    }

    @Override
    public byte[] stamp(byte[] data) {
        try {
            TimeStampRequestGenerator gen = new TimeStampRequestGenerator();
            gen.setCertReq(true); // TSA sertifikası damganın içinde gelsin, doğrulayan ayrıca aramasın
            TimeStampRequest request = gen.generate(TSPAlgorithms.SHA256,
                    MessageDigest.getInstance("SHA-256").digest(data));
            TimeStampResponse response = response(request.getEncoded());
            if (response.getTimeStampToken() == null) {
                throw new IllegalStateException("Zaman damgası verilmedi: " + response.getStatusString());
            }
            return response.getTimeStampToken().getEncoded();
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Zaman damgası alınamadı", e);
        }
    }

    private synchronized TimeStampResponse response(byte[] encoded) {
        loadOrCreateKey();
        try {
            var digests = new JcaDigestCalculatorProviderBuilder().build();
            TimeStampTokenGenerator tokens = new TimeStampTokenGenerator(
                    new JcaSimpleSignerInfoGeneratorBuilder().build("SHA256withECDSA", key, certificate),
                    digests.get(new AlgorithmIdentifier(TSPAlgorithms.SHA256)), POLICY);
            tokens.addCertificates(new JcaCertStore(List.of(certificate)));
            TimeStampResponseGenerator responses = new TimeStampResponseGenerator(tokens, ACCEPTED);

            TimeStampRequest request;
            try {
                request = new TimeStampRequest(encoded);
            } catch (IOException | RuntimeException e) {
                return responses.generateFailResponse(PKIStatus.REJECTION, PKIFailureInfo.badDataFormat,
                        "İstek okunamadı");
            }
            try {
                return responses.generateGrantedResponse(request, new BigInteger(127, random).add(BigInteger.ONE),
                        new Date());
            } catch (TSPException e) {
                // Ör. SHA-1 özeti ya da tanınmayan politika.
                return responses.generateRejectedResponse(e);
            }
        } catch (GeneralSecurityException | OperatorCreationException | TSPException e) {
            throw new IllegalStateException("Zaman damgası üretilemedi", e);
        }
    }

    private void loadOrCreateKey() {
        if (usable()) {
            return;
        }
        if (password.length == 0) {
            throw new IllegalStateException("DSV_KEYSTORE_PASSWORD ortam değişkeni ayarlanmamış");
        }
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            if (Files.exists(file)) {
                try (InputStream in = Files.newInputStream(file)) {
                    ks.load(in, password);
                }
                key = (PrivateKey) ks.getKey(ALIAS, password);
                certificate = (X509Certificate) ks.getCertificate(ALIAS);
                if (usable()) {
                    return;
                }
            }
            // İlk çalıştırma ya da sertifika bitmek üzere. Eski damgalar etkilenmez: sertifikaları içlerinde.
            KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
            gen.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair pair = gen.generateKeyPair();
            X509Certificate issued = ca.issueTimestamping(new JcaPKCS10CertificationRequestBuilder(SUBJECT, pair.getPublic())
                    .build(new JcaContentSignerBuilder("SHA256withECDSA").build(pair.getPrivate())));
            ks.load(null, null);
            ks.setKeyEntry(ALIAS, pair.getPrivate(), password, new Certificate[] { issued, ca.rootCertificate() });
            Files.createDirectories(file.getParent());
            try (OutputStream out = Files.newOutputStream(file)) {
                ks.store(out, password);
            }
            key = pair.getPrivate();
            certificate = issued;
        } catch (GeneralSecurityException | OperatorCreationException | IOException e) {
            key = null;
            certificate = null;
            throw new IllegalStateException("Zaman damgası anahtarı yüklenemedi: " + file, e);
        }
    }

    private boolean usable() {
        return certificate != null && certificate.getNotAfter().toInstant().isAfter(Instant.now().plus(RENEW_BEFORE));
    }
}
