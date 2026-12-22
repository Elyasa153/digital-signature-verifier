package com.trustlayer.dsv.ra;

import java.time.Instant;

import com.trustlayer.dsv.common.Algorithm;

/** Kurum başvurusu (K11). {@code id} onaydan sonra kurum kimliği ve operatör kullanıcı adı olur. */
public record Application(String id, String displayName, Algorithm algorithm, String contactName, String email,
        Status status, Instant createdAt, String note, String csr) {

    /** Gizli anahtar kurumda mı kalıyor? O zaman başvuru kurumun kendi sertifika isteğini taşır. */
    public boolean ownKey() {
        return !csr.isEmpty();
    }

    public enum Status {
        /** E-postaya gönderilen tek kullanımlık kod bekleniyor (bant dışı doğrulama). */
        KOD_BEKLIYOR("Kod bekleniyor"),
        /** Kurum e-postasını kontrol ettiğini kanıtladı; CA yöneticisinin kararı bekleniyor. */
        ONAY_BEKLIYOR("Onay bekliyor"),
        ONAYLANDI("Onaylandı"),
        REDDEDILDI("Reddedildi");

        private final String etiket;

        Status(String etiket) {
            this.etiket = etiket;
        }

        /** Ekranda gösterilen Türkçe ad; kayıtta ve formlarda sabit ad ({@link #name()}) kullanılır. */
        public String etiket() {
            return etiket;
        }
    }

    Application with(Status newStatus, String newNote) {
        return new Application(id, displayName, algorithm, contactName, email, newStatus, createdAt, newNote, csr);
    }
}
