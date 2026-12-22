package com.trustlayer.dsv.arac;

import java.io.Console;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampToken;

import com.trustlayer.dsv.common.Algorithm;
import com.trustlayer.dsv.common.SigningIdentity;
import com.trustlayer.dsv.institution.AnahtarIstegi;
import com.trustlayer.dsv.signature.PdfSigner;

/**
 * Kurumun kendi bilgisayarında çalışan komut satırı aracı: anahtarı üretir, belgeyi imzalar.
 * Gizli anahtar ağa çıkmaz; sunucuya yalnız sertifika isteği ve imza değerinin özeti (zaman damgası için) gider.
 */
public final class KurumAraci {

    static final String PASSWORD_VARIABLE = "DSV_KURUM_PAROLA";
    static final int MIN_PASSWORD = 10;

    private static final Set<String> COMMANDS = Set.of("anahtar", "imzala");
    private static final String ALIAS = "kurum";
    private static final String USAGE = """
            Kullanım:
              anahtar --ad "Kurum Adı" [--algoritma ECDSA_P256|RSA_2048|RSA_3072] [--klasor .]
              imzala --anahtar kurum.p12 --sertifika kurum.pem --sunucu http://localhost:8080 --belge belge.pdf
            Parola DSV_KURUM_PAROLA değişkeninden okunur, yoksa sorulur.""";

    private KurumAraci() {
    }

    public static boolean handles(String[] args) {
        return args.length > 0 && COMMANDS.contains(args[0]);
    }

    public static int run(String[] args) {
        return run(args, password(), System.out);
    }

    /** @return işletim sistemine dönecek çıkış kodu; hata varsa 1 */
    static int run(String[] args, char[] password, PrintStream out) {
        try {
            if (password.length < MIN_PASSWORD) {
                throw new IllegalArgumentException("Parola en az " + MIN_PASSWORD + " karakter olmalı.");
            }
            Map<String, String> options = options(args);
            if ("anahtar".equals(args[0])) {
                createKey(options, password, out);
            } else {
                sign(options, password, out);
            }
            return 0;
        } catch (IllegalArgumentException | IllegalStateException e) {
            out.println("Hata: " + e.getMessage());
        } catch (FileAlreadyExistsException e) {
            out.println("Hata: dosya zaten var, üzerine yazılmadı: " + e.getFile());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            out.println("Hata: işlem kesildi.");
        } catch (Exception e) {
            out.println("Hata: " + e);
        }
        return 1;
    }

    private static void createKey(Map<String, String> options, char[] password, PrintStream out) throws Exception {
        String name = required(options, "ad");
        Algorithm algorithm = Algorithm.valueOf(options.getOrDefault("algoritma", "ECDSA_P256"));
        Path dir = Path.of(options.getOrDefault("klasor", "."));
        Path keyFile = dir.resolve("kurum.p12");
        Path requestFile = dir.resolve("kurum.csr");
        if (Files.exists(requestFile)) {
            throw new FileAlreadyExistsException(requestFile.toString());
        }

        KeyPair pair = AnahtarIstegi.generate(algorithm);
        PKCS10CertificationRequest csr = AnahtarIstegi.request(pair, name);
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry(ALIAS, pair.getPrivate(), password, new Certificate[] { placeholder(pair, csr) });
        Files.createDirectories(dir);
        // CREATE_NEW: var olan bir anahtarın üzerine yazılırsa kurum imza yetkisini kaybeder.
        try (OutputStream file = Files.newOutputStream(keyFile, StandardOpenOption.CREATE_NEW)) {
            ks.store(file, password);
        }
        Files.writeString(requestFile, "-----BEGIN CERTIFICATE REQUEST-----\n"
                + Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(csr.getEncoded())
                + "\n-----END CERTIFICATE REQUEST-----\n", StandardCharsets.US_ASCII, StandardOpenOption.CREATE_NEW);
        out.println("Gizli anahtar: " + keyFile + " (kimseye göndermeyin, yedeğini alın)");
        out.println("Sertifika isteği: " + requestFile + " (başvuru formuna bunu yükleyin)");
    }

    /** PKCS#12 anahtarı sertifikasız saklayamaz; CA'nın sertifikası gelene kadar kendinden imzalı bir yer tutucu. */
    private static X509Certificate placeholder(KeyPair pair, PKCS10CertificationRequest csr) throws Exception {
        String algorithm = "EC".equals(pair.getPrivate().getAlgorithm()) ? "SHA256withECDSA" : "SHA256withRSA";
        Instant now = Instant.now();
        return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(csr.getSubject(),
                BigInteger.ONE, Date.from(now), Date.from(now.plus(Duration.ofDays(3650))), csr.getSubject(),
                pair.getPublic()).build(new JcaContentSignerBuilder(algorithm).build(pair.getPrivate())));
    }

    private static void sign(Map<String, String> options, char[] password, PrintStream out) throws Exception {
        Path document = Path.of(required(options, "belge"));
        URI tsa = URI.create(required(options, "sunucu").replaceFirst("/+$", "") + "/tsa");
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(Path.of(required(options, "anahtar")))) {
            ks.load(in, password);
        } catch (IOException e) {
            throw new IllegalArgumentException("Anahtar dosyası açılamadı (yol ya da parola yanlış).", e);
        }
        List<X509Certificate> chain = chain(Path.of(required(options, "sertifika")));
        X509Certificate certificate = chain.get(0);
        if (!certificate.getPublicKey().equals(ks.getCertificate(ALIAS).getPublicKey())) {
            throw new IllegalArgumentException("Sertifika bu anahtara ait değil.");
        }
        certificate.checkValidity();

        X509Certificate root = chain.get(chain.size() - 1);
        PdfSigner signer = PdfSigner.standalone(signature -> stamp(signature, tsa, root));
        SigningIdentity identity = new SigningIdentity(ALIAS, (PrivateKey) ks.getKey(ALIAS, password), chain);
        byte[] signed;
        try {
            signed = signer.sign(Files.readAllBytes(document), identity);
        } catch (IllegalArgumentException e) {
            // İmzalayıcı bütün hataları sarar; kullanıcı asıl nedeni (ör. sunucuya ulaşılamadı) görmeli.
            for (Throwable t = e.getCause(); t != null; t = t.getCause()) {
                if (t instanceof IllegalStateException stampFailure) {
                    throw stampFailure;
                }
            }
            throw e;
        }
        Path target = document.resolveSibling(document.getFileName().toString().replaceFirst("(?i)(-imzasiz)?\\.pdf$", "")
                + "-imzali.pdf");
        Files.write(target, signed, StandardOpenOption.CREATE_NEW);
        out.println("İmzalı belge: " + target);
    }

    private static List<X509Certificate> chain(Path file) throws IOException, GeneralSecurityException {
        List<X509Certificate> chain = new ArrayList<>();
        try (InputStream in = Files.newInputStream(file)) {
            for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                chain.add((X509Certificate) c);
            }
        }
        if (chain.size() < 2) {
            throw new IllegalArgumentException("Sertifika dosyasında kurum ve kök sertifikası olmalı; panelden indirin.");
        }
        chain.get(0).verify(chain.get(1).getPublicKey());
        return chain;
    }

    /** Damga isteğe (özet, nonce) ve kök sertifikaya karşı doğrulanır: araya giren sahte damga belgeye girmez. */
    private static byte[] stamp(byte[] signature, URI tsa, X509Certificate root) {
        try {
            TimeStampRequestGenerator gen = new TimeStampRequestGenerator();
            gen.setCertReq(true);
            TimeStampRequest request = gen.generate(TSPAlgorithms.SHA256,
                    MessageDigest.getInstance("SHA-256").digest(signature), new BigInteger(64, new SecureRandom()));
            HttpResponse<byte[]> response = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build()
                    .send(HttpRequest.newBuilder(tsa).timeout(Duration.ofSeconds(20))
                            .header("Content-Type", "application/timestamp-query")
                            .POST(HttpRequest.BodyPublishers.ofByteArray(request.getEncoded())).build(),
                            HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() != 200) {
                throw new IllegalStateException("sunucu HTTP " + response.statusCode() + " döndü");
            }
            TimeStampResponse reply = new TimeStampResponse(response.body());
            reply.validate(request);
            TimeStampToken token = reply.getTimeStampToken();
            if (token == null) {
                throw new IllegalStateException("sunucu damga vermedi");
            }
            X509CertificateHolder holder = (X509CertificateHolder) token.getCertificates().getMatches(token.getSID())
                    .iterator().next();
            new JcaX509CertificateConverter().getCertificate(holder).verify(root.getPublicKey());
            token.validate(new JcaSimpleSignerInfoVerifierBuilder().build(holder));
            return token.getEncoded();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Zaman damgası alınamadı: işlem kesildi", e);
        } catch (Exception e) {
            throw new IllegalStateException("Zaman damgası alınamadı (" + tsa + "): " + e, e);
        }
    }

    private static Map<String, String> options(String[] args) {
        Map<String, String> options = new HashMap<>();
        for (int i = 1; i < args.length; i += 2) {
            if (!args[i].startsWith("--") || i + 1 == args.length) {
                throw new IllegalArgumentException("Anlaşılmayan seçenek: " + args[i] + "\n" + USAGE);
            }
            options.put(args[i].substring(2), args[i + 1]);
        }
        return options;
    }

    private static String required(Map<String, String> options, String name) {
        String value = options.get(name);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("--" + name + " gerekli.\n" + USAGE);
        }
        return value;
    }

    /** Parola komut satırından alınmaz: süreç listesinde ve kabuk geçmişinde görünürdü. */
    private static char[] password() {
        String value = System.getenv(PASSWORD_VARIABLE);
        if (value != null) {
            return value.toCharArray();
        }
        Console console = System.console();
        char[] typed = console == null ? null : console.readPassword("Anahtar parolası: ");
        return typed == null ? new char[0] : typed;
    }
}
