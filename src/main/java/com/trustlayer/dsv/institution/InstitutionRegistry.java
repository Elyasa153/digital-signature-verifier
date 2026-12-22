package com.trustlayer.dsv.institution;

import java.security.cert.X509Certificate;
import java.util.List;

import org.bouncycastle.pkcs.PKCS10CertificationRequest;

import com.trustlayer.dsv.common.Algorithm;
import com.trustlayer.dsv.common.SigningIdentity;

/**
 * Kurum kaydı ve kurum anahtarlarının saklanması (İP-5).
 * Anahtar ya burada üretilir ya da kurumun kendi bilgisayarında kalır; ikincisinde burada yalnız sertifika durur.
 * CA iki durumda da yalnızca CSR görür.
 */
public interface InstitutionRegistry {

    /** Anahtar çifti üret → CSR → {@code CertificateAuthority.issue} → parolalı PKCS#12'ye yaz. */
    Institution enroll(String id, String displayName, Algorithm algorithm);

    /**
     * Kayıtlı kurum için aynı ad ve algoritmayla yeni anahtar çifti ve sertifika; eskisinin yerine geçer.
     * Eski belgeler kendi sertifikalarını taşıdığı için eski anahtar saklanmaz.
     */
    Institution renew(String id);

    /** Anahtarını kendi üreten kurum: yalnız sertifikası saklanır. */
    Institution enroll(String id, String displayName, PKCS10CertificationRequest csr);

    /** Anahtarını kendi üreten kurum için, yeni anahtarının isteğiyle yeni sertifika. */
    Institution renew(String id, PKCS10CertificationRequest csr);

    /** Daha önce bir kuruma verilmiş anahtar yeniden kullanılamaz: çalınmış bir anahtar geri dönebilirdi. */
    void requireUnusedKey(PKCS10CertificationRequest csr);

    /** Gizli anahtar bu sunucuda mı? Değilse {@link #signingIdentity} kullanılamaz. */
    boolean holdsKey(String institutionId);

    X509Certificate certificate(String institutionId);

    /** Panelde imza atmak için kurumun anahtarı ve zinciri. */
    SigningIdentity signingIdentity(String institutionId);

    List<Institution> all();
}
