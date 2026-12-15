package com.trustlayer.dsv.signature;

import java.time.Instant;

/**
 * @param signer   imzalayan kurumun sertifikadaki adı; {@link Verdict#UNSIGNED} ise null
 * @param signedAt imzadaki zaman; {@link Verdict#UNSIGNED} ise null
 * @param detail   kullanıcıya gösterilecek kısa açıklama
 * @param evidence kararın dayandığı veriler; imza hiç okunamadıysa null
 */
public record VerificationResult(Verdict verdict, String signer, Instant signedAt, String detail, Evidence evidence) {

    public VerificationResult(Verdict verdict, String signer, Instant signedAt, String detail) {
        this(verdict, signer, signedAt, detail, null);
    }
}
