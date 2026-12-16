package com.trustlayer.dsv.ca;

import java.security.cert.CRLReason;
import java.util.List;

/** RFC 5280 §5.3.1 iptal sebeplerinin Türkçe adları; yönetim formu ve doğrulama kanıtı aynı adları kullanır. */
public final class IptalSebebi {

    /** Yönetim formunda sunulan sebepler. CA'nın kendisi, öznitelik otoritesi ve askıya alma bu sistemde yok. */
    public static final List<CRLReason> SECENEKLER = List.of(CRLReason.KEY_COMPROMISE, CRLReason.AFFILIATION_CHANGED,
            CRLReason.SUPERSEDED, CRLReason.CESSATION_OF_OPERATION, CRLReason.PRIVILEGE_WITHDRAWN);

    private IptalSebebi() {
    }

    public static String etiket(CRLReason reason) {
        return switch (reason) {
            case KEY_COMPROMISE -> "Gizli anahtar ele geçirildi";
            case AFFILIATION_CHANGED -> "Kurum bilgisi değişti";
            case SUPERSEDED -> "Yerine yeni sertifika verildi";
            case CESSATION_OF_OPERATION -> "Kurum faaliyetini durdurdu";
            case PRIVILEGE_WITHDRAWN -> "Yetki geri alındı";
            case UNSPECIFIED -> "Belirtilmedi";
            default -> reason.name();
        };
    }
}
