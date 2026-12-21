package com.trustlayer.dsv.signature;

import java.security.cert.CRLReason;
import java.time.Instant;
import java.util.List;

import com.trustlayer.dsv.ca.IptalSebebi;

/**
 * Doğrulama kararının dayandığı ham veriler; doğrulama sayfasındaki "Kanıt" bölümünde gösterilir.
 * Kontroller ilk başarısızlıkta durduğu için sonraki adımların alanları null olabilir.
 *
 * @param fileSize           yüklenen PDF'in bayt sayısı
 * @param byteRange          imzanın kapsadığı aralık: [başlangıç1, uzunluk1, başlangıç2, uzunluk2]; arada /Contents boşluğu
 * @param digestAlgorithm    özet algoritması (ör. SHA-256)
 * @param signedDigest       imzaya kayıtlı belge özeti (CMS messageDigest), onaltılık
 * @param actualDigest       yüklenen dosyanın imzalı aralığından şimdi hesaplanan özet, onaltılık
 * @param signatureAlgorithm imza algoritması (ör. SHA256withECDSA)
 * @param key                imzalayan anahtar (ör. RSA 2048 bit, EC P-256)
 * @param subject            imzalayan sertifikanın sahibi
 * @param issuer             imzalayan sertifikayı veren
 * @param serial             sertifika seri numarası, onaltılık
 * @param notBefore          sertifika geçerlilik başlangıcı
 * @param notAfter           sertifika geçerlilik sonu
 * @param root               güvenilen kök sertifikanın sahibi
 * @param crlIssued          kontrol edilen CRL'in yayım zamanı
 * @param crlNext            CRL'in bir sonraki yayım zamanı
 * @param revokedAt          sertifika iptal edildiyse CRL'deki iptal anı, değilse null
 * @param revocationReason   CRL'deki RFC 5280 iptal sebebi, iptal yoksa null
 * @param timestamp          imzaya gömülü zaman damgası, yoksa null
 */
public record Evidence(long fileSize, List<Long> byteRange,
                       String digestAlgorithm, String signedDigest, String actualDigest,
                       String signatureAlgorithm, String key,
                       String subject, String issuer, String serial, Instant notBefore, Instant notAfter,
                       String root, Instant crlIssued, Instant crlNext,
                       Instant revokedAt, CRLReason revocationReason, Timestamp timestamp) {

    public String revocationReasonLabel() {
        return revocationReason == null ? null : IptalSebebi.etiket(revocationReason);
    }

    /** RFC 5280 sebep kodu (CRLReason ile aynı sıra). */
    public int revocationReasonCode() {
        return revocationReason == null ? -1 : revocationReason.ordinal();
    }

    public boolean hasByteRange() {
        return byteRange != null && byteRange.size() == 4 && fileSize > 0;
    }

    /** İmza boşluğunun (/Contents) dosyadaki başlangıç yüzdesi; şerit çizimi için. */
    public double gapStartPercent() {
        return hasByteRange() ? 100.0 * byteRange.get(1) / fileSize : 0;
    }

    public double gapPercent() {
        return hasByteRange() ? 100.0 * (byteRange.get(2) - byteRange.get(1)) / fileSize : 0;
    }

    public long gapLength() {
        return hasByteRange() ? byteRange.get(2) - byteRange.get(1) : 0;
    }

    /** İmzanın kapsamadığı, dosya sonuna eklenmiş bayt sayısı (0 değilse belge sonradan uzatılmış). */
    public long uncoveredTail() {
        return hasByteRange() ? Math.max(0, fileSize - byteRange.get(2) - byteRange.get(3)) : 0;
    }

    public boolean digestsMatch() {
        return signedDigest != null && signedDigest.equals(actualDigest);
    }
}
