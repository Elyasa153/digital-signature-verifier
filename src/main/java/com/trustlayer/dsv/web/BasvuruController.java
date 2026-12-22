package com.trustlayer.dsv.web;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

import com.trustlayer.dsv.common.Algorithm;
import com.trustlayer.dsv.ra.Application;
import com.trustlayer.dsv.ra.RegistrationAuthority;
import com.trustlayer.dsv.ra.VerificationCodeSender;

/** Kurum başvurusu (K11 adım 1-2): hesapsız form → e-posta kodu → CA yöneticisi onayı bekler. */
@Controller
class BasvuruController {

    private final RegistrationAuthority ra;
    private final AccountStore accounts;
    private final BasvuruRateLimiter rateLimiter;
    private final VerificationCodeSender codeSender;

    BasvuruController(RegistrationAuthority ra, AccountStore accounts, BasvuruRateLimiter rateLimiter,
            VerificationCodeSender codeSender) {
        this.ra = ra;
        this.accounts = accounts;
        this.rateLimiter = rateLimiter;
        this.codeSender = codeSender;
    }

    /** "Kod günlüğe yazılır" notu yalnız e-posta sunucusu yokken görünür. */
    @ModelAttribute("demoEposta")
    boolean demoEmail() {
        return codeSender.demo();
    }

    @GetMapping("/basvuru")
    String form(Model model) {
        model.addAttribute("algoritmalar", Algorithm.values());
        return "basvuru";
    }

    @PostMapping("/basvuru")
    String apply(@RequestParam String kod, @RequestParam String ad, @RequestParam(required = false) Algorithm algoritma,
            @RequestParam String yetkili, @RequestParam String eposta,
            @RequestParam(required = false) MultipartFile csr,
            HttpServletRequest request, HttpServletResponse response, Model model) {
        model.addAttribute("algoritmalar", Algorithm.values());
        if (!rateLimiter.tryAcquire(request.getRemoteAddr())) {
            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            model.addAttribute("hata", "Çok fazla başvuru yaptınız. Lütfen 10 dakika sonra tekrar deneyin.");
            model.addAttribute("girdi", new Girdi(kod, ad, algoritma, yetkili, eposta));
            return "basvuru";
        }
        try {
            if (accounts.exists(kod.trim())) {
                throw new IllegalArgumentException("Bu kısa kod kullanılamaz: " + kod.trim());
            }
            Application app = ra.apply(kod, ad, algoritma, yetkili, eposta, CsrDosyasi.oku(csr));
            model.addAttribute("basvuru", app);
        } catch (IllegalArgumentException e) {
            model.addAttribute("hata", e.getMessage());
            model.addAttribute("girdi", new Girdi(kod, ad, algoritma, yetkili, eposta));
        }
        return "basvuru";
    }

    @PostMapping("/basvuru/kod")
    String confirm(@RequestParam String kod, @RequestParam String dogrulamaKodu, Model model) {
        model.addAttribute("algoritmalar", Algorithm.values());
        try {
            model.addAttribute("onayBekliyor", ra.confirm(kod, dogrulamaKodu));
        } catch (IllegalArgumentException e) {
            model.addAttribute("hata", e.getMessage());
            model.addAttribute("kodBekleyen", kod);
        }
        return "basvuru";
    }

    /** Hatalı gönderimde form dolu geri gelsin. */
    record Girdi(String kod, String ad, Algorithm algoritma, String yetkili, String eposta) {
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    String badAlgorithm(Model model) {
        model.addAttribute("algoritmalar", Algorithm.values());
        model.addAttribute("hata", "Geçersiz algoritma.");
        return "basvuru";
    }
}
