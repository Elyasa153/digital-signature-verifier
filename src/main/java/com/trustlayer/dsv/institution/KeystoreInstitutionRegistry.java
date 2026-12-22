package com.trustlayer.dsv.institution;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.trustlayer.dsv.ca.CertificateAuthority;
import com.trustlayer.dsv.common.Algorithm;
import com.trustlayer.dsv.common.Certificates;
import com.trustlayer.dsv.common.SigningIdentity;

/**
 * Kurum anahtarları {@code <runtime>/institutions/<id>.p12} içinde, parolalı (K5).
 * Anahtarını kendi üreten kurumun yalnız sertifikası {@code <id>.pem} olarak durur.
 * CA yalnızca CSR görür (K4).
 */
@Component
class KeystoreInstitutionRegistry implements InstitutionRegistry {

    private static final Pattern ID = Pattern.compile("[a-z0-9-]+");
    private static final String ALIAS = "kurum";

    private final CertificateAuthority ca;
    private final Path dir;
    private final char[] password;

    KeystoreInstitutionRegistry(CertificateAuthority ca, @Value("${dsv.runtime-dir}") Path runtimeDir,
            @Value("${dsv.keystore-password}") String password) {
        this.ca = ca;
        this.dir = runtimeDir.resolve("institutions");
        this.password = password.toCharArray();
    }

    @Override
    public synchronized Institution enroll(String id, String displayName, Algorithm algorithm) {
        requireNew(id);
        return create(id, displayName, algorithm);
    }

    @Override
    public synchronized Institution enroll(String id, String displayName, PKCS10CertificationRequest csr) {
        requireNew(id);
        return certify(id, displayName, csr);
    }

    private void requireNew(String id) {
        if (Files.exists(file(id)) || Files.exists(certFile(id))) {
            throw new IllegalArgumentException("Kurum zaten kayıtlı: " + id);
        }
    }

    @Override
    public synchronized Institution renew(String id) {
        X509Certificate old = signingIdentity(id).certificate();
        return create(id, Certificates.commonName(old), AnahtarIstegi.algorithmOf(old.getPublicKey()));
    }

    @Override
    public synchronized Institution renew(String id, PKCS10CertificationRequest csr) {
        if (holdsKey(id)) {
            throw new IllegalArgumentException("Bu kurumun anahtarı sunucuda üretilir: " + id);
        }
        return certify(id, Certificates.commonName(certificate(id)), csr);
    }

    private Institution certify(String id, String displayName, PKCS10CertificationRequest csr) {
        requireUnusedKey(csr);
        X509Certificate cert = ca.issue(csr, id, displayName);
        try {
            Files.createDirectories(dir);
            // Anahtar önce "kullanıldı" yazılır: yarıda kesilirse en kötü ihtimalle kurum yeni anahtar üretir.
            Files.writeString(usedKeys(), fingerprint(cert.getPublicKey()) + "\n", StandardCharsets.US_ASCII,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            Path temp = dir.resolve(id + ".pem.yeni");
            Files.writeString(temp, Certificates.toPem(cert), StandardCharsets.US_ASCII);
            Files.move(temp, certFile(id), StandardCopyOption.REPLACE_EXISTING);
            return new Institution(id, displayName, AnahtarIstegi.algorithmOf(cert.getPublicKey()));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Override
    public synchronized void requireUnusedKey(PKCS10CertificationRequest csr) {
        PublicKey key = AnahtarIstegi.publicKey(csr);
        String print = fingerprint(key);
        try {
            if (Files.exists(usedKeys()) && Files.readAllLines(usedKeys()).contains(print)
                    || all().stream().anyMatch(i -> fingerprint(certificate(i.id()).getPublicKey()).equals(print))) {
                throw new IllegalArgumentException("Bu anahtar daha önce kullanılmış. Yeni bir anahtar üretin.");
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Override
    public synchronized boolean holdsKey(String institutionId) {
        return Files.exists(file(institutionId));
    }

    @Override
    public synchronized X509Certificate certificate(String institutionId) {
        Path pem = certFile(institutionId);
        if (!Files.exists(pem)) {
            return signingIdentity(institutionId).certificate();
        }
        try (InputStream in = Files.newInputStream(pem)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException("Kurum sertifikası okunamadı: " + institutionId, e);
        }
    }

    private Institution create(String id, String displayName, Algorithm algorithm) {
        Path file = file(id);
        try {
            KeyPair pair = AnahtarIstegi.generate(algorithm);
            X509Certificate cert = ca.issue(AnahtarIstegi.request(pair, displayName), id, displayName);

            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(null, null);
            ks.setKeyEntry(ALIAS, pair.getPrivate(), password, new Certificate[] { cert, ca.rootCertificate() });
            Files.createDirectories(dir);
            // Önce yan dosyaya yazılır: yenileme yarıda kesilirse eski anahtar deposu bozulmaz.
            Path temp = dir.resolve(id + ".p12.yeni");
            try (OutputStream out = Files.newOutputStream(temp)) {
                ks.store(out, password);
            }
            Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
            return new Institution(id, displayName, algorithm);
        } catch (GeneralSecurityException | OperatorCreationException e) {
            throw new IllegalStateException("Kurum kaydedilemedi: " + id, e);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Override
    public synchronized SigningIdentity signingIdentity(String institutionId) {
        KeyStore ks = load(institutionId);
        try {
            PrivateKey key = (PrivateKey) ks.getKey(ALIAS, password);
            List<X509Certificate> chain = Arrays.stream(ks.getCertificateChain(ALIAS))
                    .map(X509Certificate.class::cast).toList();
            return new SigningIdentity(institutionId, key, chain);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Kurum anahtarı açılamadı: " + institutionId, e);
        }
    }

    @Override
    public synchronized List<Institution> all() {
        if (!Files.isDirectory(dir)) {
            return List.of();
        }
        List<Institution> result = new ArrayList<>();
        try (Stream<Path> files = Files.list(dir)) {
            for (Path f : files.filter(p -> p.toString().endsWith(".p12") || p.toString().endsWith(".pem")).sorted().toList()) {
                String id = f.getFileName().toString().replaceFirst("\\.(p12|pem)$", "");
                X509Certificate cert = certificate(id);
                result.add(new Institution(id, Certificates.commonName(cert),
                        AnahtarIstegi.algorithmOf(cert.getPublicKey())));
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return result;
    }

    private KeyStore load(String institutionId) {
        Path file = file(institutionId);
        if (!Files.exists(file)) {
            throw new IllegalArgumentException("Kurum kayıtlı değil: " + institutionId);
        }
        try (InputStream in = Files.newInputStream(file)) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(in, password);
            return ks;
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException("Anahtar deposu açılamadı (parola?): " + institutionId, e);
        }
    }

    /** {@code id} dosya adına girer; {@code ../} gibi değerler buradan geçemez. */
    private Path file(String id) {
        if (id == null || !ID.matcher(id).matches()) {
            throw new IllegalArgumentException("Geçersiz kurum kimliği: " + id);
        }
        if (password.length == 0) {
            throw new IllegalStateException("DSV_KEYSTORE_PASSWORD ortam değişkeni ayarlanmamış");
        }
        return dir.resolve(id + ".p12");
    }

    private Path certFile(String id) {
        return file(id).resolveSibling(id + ".pem");
    }

    private Path usedKeys() {
        return dir.resolve("kullanilan-anahtarlar.txt");
    }

    private static String fingerprint(PublicKey key) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(key.getEncoded()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
