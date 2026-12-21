package com.trustlayer.dsv.tsa;

/**
 * Zaman damgası otoritesi (RFC 3161): bir özeti alır, kendi saatini ekleyip imzalar. Belgeyi hiç görmez.
 * İmza zamanını imzalayanın beyanı olmaktan çıkarır.
 */
public interface TimestampAuthority {

    /** @param request DER kodlu TimeStampReq; @return DER kodlu TimeStampResp (istek bozuksa red yanıtı) */
    byte[] respond(byte[] request);

    /** Verinin SHA-256 özeti için damga; @return DER kodlu TimeStampToken */
    byte[] stamp(byte[] data);
}
