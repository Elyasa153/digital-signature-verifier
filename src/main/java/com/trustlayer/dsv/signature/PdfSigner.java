package com.trustlayer.dsv.signature;

import java.util.function.UnaryOperator;

import com.trustlayer.dsv.common.SigningIdentity;

/** PDF'e PAdES imza gömer (İP-4, FR-6). */
public interface PdfSigner {

    /** Sertifika zinciri imzayla birlikte gömülür; doğrulayıcının ayrıca sertifika istemesi gerekmez. */
    byte[] sign(byte[] pdf, SigningIdentity identity);

    /**
     * Sunucusuz imzalama: gizli anahtar kurumun bilgisayarından çıkmaz.
     *
     * @param stamper imza değerini alır, DER kodlu zaman damgasını (TimeStampToken) döner
     */
    static PdfSigner standalone(UnaryOperator<byte[]> stamper) {
        return new PadesSignature(null, stamper);
    }
}
