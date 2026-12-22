package com.trustlayer.dsv.web;

import java.security.Principal;
import java.security.cert.CRLReason;
import java.util.List;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import com.trustlayer.dsv.ca.IptalSebebi;
import com.trustlayer.dsv.institution.Institution;
import com.trustlayer.dsv.institution.InstitutionRegistry;
import com.trustlayer.dsv.ra.AuditLog;
import com.trustlayer.dsv.ra.RegistrationAuthority;

/** CA yöneticisi ekranı (K11 adım 3-5): başvuru onayı/reddi, kurum sertifikası iptali, denetim kaydı. */
@Controller
class YonetimController {

    record KurumSatiri(Institution kurum, boolean iptal, boolean yenilenebilir, boolean anahtarKurumda) {
    }

    record SebepSecenegi(String kod, String etiket) {
    }

    private static final List<SebepSecenegi> SEBEPLER = IptalSebebi.SECENEKLER.stream()
            .map(r -> new SebepSecenegi(r.name(), IptalSebebi.etiket(r))).toList();

    private final RegistrationAuthority ra;
    private final InstitutionRegistry registry;
    private final AccountStore accounts;
    private final AuditLog audit;

    YonetimController(RegistrationAuthority ra, InstitutionRegistry registry, AccountStore accounts, AuditLog audit) {
        this.ra = ra;
        this.registry = registry;
        this.accounts = accounts;
        this.audit = audit;
    }

    @GetMapping("/yonetim")
    String page(Model model) {
        model.addAttribute("basvurular", ra.applications());
        List<KurumSatiri> kurumlar = registry.all().stream()
                .filter(i -> !i.id().startsWith("deney-"))
                .map(i -> new KurumSatiri(i, ra.isRevoked(i.id()), ra.canRenew(i.id()),
                        !registry.holdsKey(i.id()))).toList();
        model.addAttribute("kurumlar", kurumlar);
        model.addAttribute("denetim", audit.recent(30));
        model.addAttribute("iptalSebepleri", SEBEPLER);
        return "yonetim";
    }

    @PostMapping("/yonetim/onay")
    String approve(@RequestParam String kod, Principal admin, RedirectAttributes flash) {
        try {
            ra.approve(kod, admin.getName());
            // Parola yalnız bu yanıtta görünür; yönetici kuruma bant dışı (telefon, yüz yüze) iletir.
            flash.addFlashAttribute("yeniHesap", kod);
            flash.addFlashAttribute("yeniParola", accounts.createOperator(kod));
        } catch (IllegalArgumentException | IllegalStateException e) {
            flash.addFlashAttribute("hata", e.getMessage());
        }
        return "redirect:/yonetim";
    }

    /** İptal edilmiş sertifikanın yenisi. Operatör parolası da değişir: anahtarı çalan parolayı da almış olabilir. */
    @PostMapping("/yonetim/yenile")
    String renew(@RequestParam String kod, @RequestParam(required = false) MultipartFile csr, Principal admin, RedirectAttributes flash) {
        try {
            ra.renew(kod, admin.getName(), CsrDosyasi.oku(csr));
            String password = accounts.newPassword();
            accounts.setPassword(kod, password);
            flash.addFlashAttribute("yeniHesap", kod);
            flash.addFlashAttribute("yeniParola", password);
        } catch (IllegalArgumentException | IllegalStateException e) {
            flash.addFlashAttribute("hata", e.getMessage());
        }
        return "redirect:/yonetim";
    }

    @PostMapping("/yonetim/red")
    String reject(@RequestParam String kod, @RequestParam(defaultValue = "") String gerekce, Principal admin,
            RedirectAttributes flash) {
        try {
            ra.reject(kod, admin.getName(), gerekce);
            flash.addFlashAttribute("bilgi", "Başvuru reddedildi: " + kod);
        } catch (IllegalArgumentException e) {
            flash.addFlashAttribute("hata", e.getMessage());
        }
        return "redirect:/yonetim";
    }

    @PostMapping("/yonetim/iptal")
    String revoke(@RequestParam String kod, @RequestParam String sebep, @RequestParam(defaultValue = "") String gerekce,
            Principal admin, RedirectAttributes flash) {
        try {
            // valueOf bilinmeyen adda IllegalArgumentException atar; RA ayrıca yalnız formdaki sebepleri kabul eder.
            CRLReason reason = CRLReason.valueOf(sebep);
            ra.revoke(kod, admin.getName(), reason, gerekce);
            flash.addFlashAttribute("bilgi", "Sertifika iptal edildi: " + kod
                    + (IptalSebebi.oncekiImzalarGecerli(reason)
                            ? ". İptalden önce damgalanmış belgeler geçerli kalır, diğerleri \"iptal\" görünür."
                            : ". Bu kurumun imzaladığı bütün belgeler artık doğrulamada \"iptal\" görünür."));
        } catch (IllegalArgumentException | IllegalStateException e) {
            flash.addFlashAttribute("hata", e.getMessage());
        }
        return "redirect:/yonetim";
    }
}
