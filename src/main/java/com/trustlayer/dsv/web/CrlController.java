package com.trustlayer.dsv.web;

import java.security.cert.CRLException;
import java.security.cert.CertificateEncodingException;
import java.util.Base64;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import com.trustlayer.dsv.ca.CertificateAuthority;

/** Kurum sertifikalarındaki CRL Distribution Point adresi; Adobe gibi dış okuyucular iptali buradan görür. */
@RestController
class CrlController {

    private final CertificateAuthority ca;

    CrlController(CertificateAuthority ca) {
        this.ca = ca;
    }

    @GetMapping("/crl")
    ResponseEntity<byte[]> crl() throws CRLException {
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("application/pkix-crl"))
                .body(ca.currentCrl().getEncoded());
    }

    /** Kök sertifika (PEM): dış doğrulayıcı (Adobe, openssl) güven kökü olarak ekler. Gizli değildir. */
    @GetMapping("/kok-sertifika")
    ResponseEntity<String> root() throws CertificateEncodingException {
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("application/x-pem-file"))
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"trustlayer-kok.pem\"")
                .body("-----BEGIN CERTIFICATE-----\n"
                        + Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(ca.rootCertificate().getEncoded())
                        + "\n-----END CERTIFICATE-----\n");
    }
}
