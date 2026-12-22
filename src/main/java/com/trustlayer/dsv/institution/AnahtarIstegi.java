package com.trustlayer.dsv.institution;

import java.io.IOException;
import java.io.StringReader;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCSException;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

import com.trustlayer.dsv.common.Algorithm;

/** Anahtar çifti üretimi ve sertifika isteği (CSR, PKCS#10): sunucuda ya da kurumun kendi bilgisayarında. */
public final class AnahtarIstegi {

    /** 3072 bit RSA isteği ~2 KB; fazlası istek değildir. */
    public static final int MAX_PEM = 10_000;

    private AnahtarIstegi() {
    }

    public static KeyPair generate(Algorithm algorithm) throws GeneralSecurityException {
        KeyPairGenerator gen;
        switch (algorithm) {
            case RSA_2048 -> {
                gen = KeyPairGenerator.getInstance("RSA");
                gen.initialize(2048);
            }
            case RSA_3072 -> {
                gen = KeyPairGenerator.getInstance("RSA");
                gen.initialize(3072);
            }
            case ECDSA_P256 -> {
                gen = KeyPairGenerator.getInstance("EC");
                gen.initialize(new ECGenParameterSpec("secp256r1"));
            }
            default -> throw new IllegalArgumentException("Desteklenmeyen algoritma: " + algorithm);
        }
        return gen.generateKeyPair();
    }

    /** İstek, içindeki açık anahtarın gizli eşiyle imzalanır; gizli anahtar isteğe girmez. */
    public static PKCS10CertificationRequest request(KeyPair pair, String displayName) throws OperatorCreationException {
        String algorithm = "EC".equals(pair.getPrivate().getAlgorithm()) ? "SHA256withECDSA" : "SHA256withRSA";
        var subject = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.C, "TR").addRDN(BCStyle.O, displayName)
                .addRDN(BCStyle.CN, displayName).build();
        return new JcaPKCS10CertificationRequestBuilder(subject, pair.getPublic())
                .build(new JcaContentSignerBuilder(algorithm).build(pair.getPrivate()));
    }

    /**
     * Kurumun yüklediği PEM isteğini okur; imzası ve anahtar türü uygun değilse reddeder.
     * İstekteki ad kullanılmaz: sertifikaya onaylanan başvurudaki ad yazılır.
     */
    public static PKCS10CertificationRequest parse(String pem) {
        if (pem.contains("PRIVATE KEY")) {
            throw new IllegalArgumentException("Bu dosyada gizli anahtar var. Gizli anahtarı kimseye göndermeyin; "
                    + "yeni bir anahtar üretip yalnız sertifika isteğini (.csr) yükleyin.");
        }
        if (pem.length() > MAX_PEM) {
            throw new IllegalArgumentException("Sertifika isteği çok büyük.");
        }
        try (PEMParser parser = new PEMParser(new StringReader(pem))) {
            if (!(parser.readObject() instanceof PKCS10CertificationRequest csr)) {
                throw new IllegalArgumentException("Dosya bir sertifika isteği (PEM, PKCS#10) değil.");
            }
            PublicKey key = publicKey(csr);
            algorithmOf(key);
            if (!csr.isSignatureValid(new JcaContentVerifierProviderBuilder().build(key))) {
                throw new IllegalArgumentException("Sertifika isteğinin imzası geçersiz.");
            }
            return csr;
        } catch (IOException | PKCSException | OperatorCreationException e) {
            throw new IllegalArgumentException("Sertifika isteği okunamadı.", e);
        }
    }

    public static PublicKey publicKey(PKCS10CertificationRequest csr) {
        try {
            return new JcaPKCS10CertificationRequest(csr).getPublicKey();
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Sertifika isteğindeki anahtar okunamadı.", e);
        }
    }

    /** Yalnız sistemin desteklediği üç tür; zayıf ya da özel parametreli anahtar reddedilir. */
    public static Algorithm algorithmOf(PublicKey key) {
        if (key instanceof RSAPublicKey rsa && RSAKeyGenParameterSpec.F4.equals(rsa.getPublicExponent())) {
            BigInteger n = rsa.getModulus();
            if (n.bitLength() == 2048) {
                return Algorithm.RSA_2048;
            }
            if (n.bitLength() == 3072) {
                return Algorithm.RSA_3072;
            }
        }
        if (key instanceof ECPublicKey ec && isP256(ec.getParams())) {
            return Algorithm.ECDSA_P256;
        }
        throw new IllegalArgumentException("Desteklenmeyen anahtar. RSA 2048, RSA 3072 ya da ECDSA P-256 kullanın.");
    }

    private static boolean isP256(ECParameterSpec spec) {
        try {
            AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
            p.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec p256 = p.getParameterSpec(ECParameterSpec.class);
            return spec != null && p256.getCurve().equals(spec.getCurve())
                    && p256.getGenerator().equals(spec.getGenerator()) && p256.getOrder().equals(spec.getOrder());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
