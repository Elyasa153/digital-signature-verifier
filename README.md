# digital-signature-verifier (TrustLayer)

BMÜ-401 Proje 29: Dijital İmza ile Elektronik Belgelerin Doğrulanması.

Kurumlar belgeyi kendi şablonları ve veri kaynakları üzerinden otomatik üretip PAdES ile imzalar; belgeyi alan kişi
hesap açmadan ve program kurmadan doğrulama sayfasında belgenin değişmediğini, kimin ve ne zaman imzaladığını ve
sertifikanın iptal edilip edilmediğini görür. Sistem belirli bir kuruma veya belge türüne bağlı değildir.

Teknolojiler: Java 17+, Spring Boot 4, Spring Security, Bouncy Castle 1.86, Apache PDFBox 3.0.8, ZXing, Thymeleaf.

## Çalıştırma

```
./mvnw test              # tüm otomatik testler (Windows: mvnw.cmd test)
./mvnw spring-boot:run   # http://localhost:8080
```

Parolalar repoda tutulmaz, ortam değişkenlerinden okunur:

| Değişken | Ne için | Boşsa |
| --- | --- | --- |
| `DSV_KEYSTORE_PASSWORD` | CA ve kurum anahtar dosyalarını (.p12) korur | Örnek kurumlar kaydedilmez, panel imzalayamaz |
| `DSV_ADMIN_PASSWORD` | CA yöneticisi (`ca-yonetici`) girişi | Her açılışta rastgele üretilip günlüğe yazılır |
| `DSV_BASE_URL` | QR kodun ve CRL adresinin başı, ör. `http://192.168.1.20:8080` | `http://localhost:8080`; QR telefonda açılmaz |
| `DSV_DEMO_PASSWORD` | Örnek kurum operatörleri (`ornek-universite`, `ornek-hastane`) | Her açılışta rastgele üretilip günlüğe yazılır |

Örnek (PowerShell):

```
$env:DSV_KEYSTORE_PASSWORD="..."; $env:DSV_ADMIN_PASSWORD="..."; $env:DSV_DEMO_PASSWORD="..."
.\mvnw.cmd spring-boot:run
```

QR'ı telefondan okutmak için `DSV_BASE_URL` bilgisayarın ağ adresine ayarlanır, telefon aynı ağda olmalıdır. Adres
belge üretilirken QR'a yazılır; değiştirince belgeyi yeniden üretin.

Anahtarlar, CA dosyaları, CRL, başvurular ve denetim kaydı `runtime/` klasöründe tutulur; klasör `.gitignore`'dadır.
Sıfırdan başlamak için sunucuyu kapatıp `runtime/` klasörünü silmek yeterlidir.

## Sayfalar

| Adres | Kim | Ne yapar |
| --- | --- | --- |
| `/` | herkes | Sistemi tanıtan giriş sayfası |
| `/dogrula` | herkes | PDF yüklenir, imza doğrulanır (QR kod da buraya açılır) |
| `/basvuru` | herkes | Kurum başvurusu, e-posta doğrulama kodu (IP başına 10 dakikada en fazla 5 başvuru) |
| `/panel` | kurum operatörü | Kayıtlı verilerden belge üretme ve imzalı indirme |
| `/panel/sablon` | kurum operatörü | Kurumun kendi belge şablonunu yüklemesi |
| `/yonetim` | CA yöneticisi | Başvuru onayı/reddi, kurum sertifikası iptali ve yenilenmesi |
| `/crl` | herkes | Sertifika iptal listesi (CRL) |
| `/tsa` | herkes | Zaman damgası otoritesi (RFC 3161, `application/timestamp-query`) |
| `/kok-sertifika` | herkes | Kök sertifika (PEM), dış doğrulayıcılar için |

Doğrulama sonucu beşten biridir: belge geçerli, imzadan sonra değiştirilmiş, imzalayan tanınmıyor, sertifika iptal
edilmiş, elektronik imza yok.

## Uçtan uca akış

1. Kurum `/basvuru` formunu doldurur; kurumsal e-postaya 6 haneli kod gider ve kurum kodu girer.
2. CA yöneticisi `/yonetim`'de başvuruyu onaylar; kurum için anahtar çifti ve CA imzalı sertifika üretilir.
3. Kurum operatörü `/panel`'de belge türünü ve kaydı seçer; belge üretilir, PAdES ile imzalanıp indirilir.
4. Belgeyi alan kişi PDF'i `/dogrula`'ya yükler ya da belgedeki QR kodu okutur.

Örnek kurumlar (`ornek-universite` RSA-2048, `ornek-hastane` ECDSA P-256) ilk açılışta 1-2. adımlar atlanarak
hazır kaydedilir.

## Gizli anahtar kurumda

Kurum isterse gizli anahtarını hiç vermez: anahtarı kendi bilgisayarında üretir, başvuruya yalnız sertifika isteğini
(CSR) yükler. Sunucuda sadece sertifikası durur; belgeyi panelden imzasız indirip kendi bilgisayarında imzalar.
Araç, sunucuyla aynı jar'dır (`./mvnw -DskipTests package`, dosya `target/` içinde):

```
java -jar trustlayer.jar anahtar --ad "Örnek Belediye"          # kurum.p12 (gizli) + kurum.csr
# /basvuru formuna kurum.csr yüklenir; onaydan sonra /panel'den kurum.pem indirilir
java -jar trustlayer.jar imzala --anahtar kurum.p12 --sertifika kurum.pem --sunucu http://localhost:8080 --belge belge.pdf
```

Anahtar parolası `DSV_KURUM_PAROLA` değişkeninden okunur, yoksa sorulur. Sunucuya yalnız imza değerinin özeti gider
(zaman damgası için). Sertifikadaki ad CSR'dan değil, onaylanan başvurudan gelir. Bir kez kullanılmış anahtarla yeni
sertifika alınamaz.

CSR yüklemeyen kurumun anahtarı sunucuda üretilir ve saklanır (örnek kurumlar böyledir); bu durumda sunucuyu ele geçiren
o kurum adına imza atabilir.

## Zaman damgası (RFC 3161)

İmza zamanını imzalayan kurumun kendisi yazar, tek başına kanıt değildir. Bu yüzden imza değeri zaman damgası
otoritesine (TSA) damgalatılıp damga imzanın içine gömülür (PAdES B-T). Sertifika sonradan iptal edilirse:

| İptal sebebi | İptalden önce damgalanmış belge | Damgasız ya da sonra damgalanmış belge |
| --- | --- | --- |
| Kurum bilgisi değişti, yeni sertifika, faaliyet durdu, yetki geri alındı | geçerli | iptal edilmiş |
| Gizli anahtar ele geçirildi (çalınma anı bilinmez) | iptal edilmiş | iptal edilmiş |

Yalnız "yeni sertifika" ve "gizli anahtar ele geçirildi" iptallerinden sonra
CA yöneticisi `/yonetim`'den aynı kuruma yeni sertifika verebilir; operatör parolası da yenilenir. Diğer sebeplerde kurum
yeniden başvurur.

Dışarıdan denemek için:

```
openssl ts -query -data belge.txt -sha256 -cert -out istek.tsq
curl -H "Content-Type: application/timestamp-query" --data-binary @istek.tsq http://localhost:8080/tsa -o yanit.tsr
curl http://localhost:8080/kok-sertifika -o kok.pem
openssl ts -verify -data belge.txt -in yanit.tsr -CAfile kok.pem
```

Sınır: TSA, CA ile aynı sunucuda çalışır; sunucuyu ele geçiren geçmiş tarihli damga üretebilir. Gerçek kullanımda TSA
ayrı bir kuruluştur.

## E-posta (SMTP)

`spring.mail.host` ayarlanmazsa doğrulama kodu sunucu günlüğüne yazılır (demo modu). Gerçek gönderim için
`application.properties` içindeki `spring.mail.*` satırlarını doldurun; parolayı ortam değişkeninden verin.
SMTP hatasında başvuru kaydedilmez, kullanıcı aynı kısa kodla yeniden başvurabilir.

## Ters vekil sunucu

Sistem nginx gibi bir ters vekil arkasında çalışıyorsa hız sınırı istemci adresini `X-Forwarded-For` başlığından
okur (`server.forward-headers-strategy=native`). Tomcat bu başlığa yalnız yerel ağ ve loopback adreslerinden gelen
isteklerde güvenir. `/login` için sınır IP başına 10 dakikada 10 hatalı
denemedir. Hız sınırı sayaçları bellekte tutulur; sunucu yeniden başlatılınca sıfırlanır.

## Başarım deneyi (FR-10)

3 algoritma (RSA-2048, RSA-3072, ECDSA P-256) × 3 belge boyutu (100 KB, 1 MB, 10 MB) × 30 tekrar; imzalama süresi,
doğrulama süresi ve imza boyutu ölçülür. Sunucu açılmaz, ölçümler bitince uygulama kapanır.

```
./mvnw spring-boot:run -Dspring-boot.run.profiles=deney     # target/deney/olcumler.csv, ozet.csv
python scripts/deney_grafik.py                               # target/deney/grafik.png
```

## Paket yapısı

| Paket | Sorumluluk |
| --- | --- |
| `document` | Şablon + veri kaynağından (CSV) PDF üretimi, QR kod, şablon yükleme |
| `signature` | PAdES imzalama ve doğrulama |
| `ca` | Sertifika otoritesi: kök sertifika, kurum sertifikası, CRL |
| `tsa` | Zaman damgası otoritesi (RFC 3161) |
| `institution` | Kurum anahtarları (.p12) ve kayıt |
| `ra` | Kayıt otoritesi: başvuru, e-posta doğrulama, onay, denetim kaydı |
| `arac` | Kurumun bilgisayarında çalışan komut satırı aracı: anahtar üretimi, imzalama |
| `web` | Sayfalar, güvenlik ayarları, hız sınırı |
| `experiment` | Başarım deneyi |
