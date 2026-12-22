package com.trustlayer.dsv.ca;

import java.math.BigInteger;
import java.security.cert.CRLReason;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;

import org.bouncycastle.pkcs.PKCS10CertificationRequest;

/**
 * Kök sertifika otoritesi (İP-5). Kurumların gizli anahtarını hiç görmez:
 * yalnızca CSR alır, imzalı sertifika döndürür.
 */
public interface CertificateAuthority {

    /** Doğrulayıcının tek güven kökü. */
    X509Certificate rootCertificate();

    /**
     * CSR'daki açık anahtar için kök CA imzalı kurum sertifikası üretir (FR-1).
     * CSR kendi gizli anahtarıyla imzalı olmalı; değilse reddedilir.
     */
    X509Certificate issue(PKCS10CertificationRequest csr, String institutionId);

    /**
     * Anahtarını kendi üreten kurum için: ad CSR'dan değil, onaylanan başvurudan gelir. Yoksa kurum isteğe başka bir
     * kurumun adını yazıp o adla sertifika alabilirdi.
     */
    X509Certificate issue(PKCS10CertificationRequest csr, String institutionId, String displayName);

    /** Zaman damgası otoritesinin sertifikası: yalnız damga imzalayabilir (kritik EKU timeStamping, RFC 3161 §2.3). */
    X509Certificate issueTimestamping(PKCS10CertificationRequest csr);

    /**
     * Sertifikayı iptal eder; bir sonraki {@link #currentCrl()} bu seriyi, iptal anını ve RFC 5280 sebep kodunu
     * içerir (FR-2).
     */
    void revoke(BigInteger serialNumber, CRLReason reason);

    /** Sebep belirtilmeden iptal: "yetki geri alındı" (privilegeWithdrawn). */
    default void revoke(BigInteger serialNumber) {
        revoke(serialNumber, CRLReason.PRIVILEGE_WITHDRAWN);
    }

    /** Kök CA imzalı güncel iptal listesi. */
    X509CRL currentCrl();
}
