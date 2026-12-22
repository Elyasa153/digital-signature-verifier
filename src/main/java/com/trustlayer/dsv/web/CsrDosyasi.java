package com.trustlayer.dsv.web;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;

import org.springframework.web.multipart.MultipartFile;

import com.trustlayer.dsv.institution.AnahtarIstegi;

/** Formdan isteğe bağlı yüklenen sertifika isteği. */
final class CsrDosyasi {

    private CsrDosyasi() {
    }

    /** @return PEM metni; dosya seçilmediyse boş */
    static String oku(MultipartFile file) {
        if (file == null || file.isEmpty()) {
            return "";
        }
        if (file.getSize() > AnahtarIstegi.MAX_PEM) {
            throw new IllegalArgumentException("Sertifika isteği çok büyük; .csr dosyasını yükleyin.");
        }
        try {
            String pem = new String(file.getBytes(), StandardCharsets.US_ASCII).trim();
            if (pem.isEmpty()) {
                throw new IllegalArgumentException("Sertifika isteği dosyası boş.");
            }
            return pem;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
