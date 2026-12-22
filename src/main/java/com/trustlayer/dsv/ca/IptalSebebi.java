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

    /**
     * İptalden önce atıldığı kanıtlanan imza geçerli kalır mı? Anahtar ele geçirildiyse hayır: çalınma anı bilinmez,
     * iptalden önceki damga da hırsızın olabilir. Sebep belirtilmediyse de temkinli davranılır.
     */
    public static boolean oncekiImzalarGecerli(CRLReason reason) {
        return switch (reason) {
            case AFFILIATION_CHANGED, SUPERSEDED, CESSATION_OF_OPERATION, PRIVILEGE_WITHDRAWN -> true;
            default -> false;
        };
    }

    /**
     * Kurum başvurmadan yeni sertifika alabilir mi? Yalnız kurumun yetkisi sürüyorsa: anahtar ya da sertifika
     * değişiyordur. Yetkisi alınan, kapanan ya da bilgisi değişen kurum yeniden başvurur ve doğrulanır.
     */
    public static boolean yenilenebilir(CRLReason reason) {
        return reason == CRLReason.KEY_COMPROMISE || reason == CRLReason.SUPERSEDED;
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
