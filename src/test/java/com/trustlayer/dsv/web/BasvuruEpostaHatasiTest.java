package com.trustlayer.dsv.web;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mail.MailSendException;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import com.trustlayer.dsv.ra.VerificationCodeSender;

/** Hafta 8: SMTP hatasında kullanıcı anlamlı mesaj görür ve aynı kısa kodla yeniden başvurabilir. */
@SpringBootTest
@AutoConfigureMockMvc
class BasvuruEpostaHatasiTest {

    @TempDir
    static Path runtime;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("dsv.runtime-dir", runtime::toString);
        r.add("dsv.keystore-password", () -> "test-parola");
    }

    @Autowired
    MockMvc mvc;

    @MockitoBean
    VerificationCodeSender sender;

    @Test
    void mailFailureShowsMessageAndDoesNotBlockRetry() throws Exception {
        doThrow(new MailSendException("SMTP bağlantısı reddedildi"))
                .when(sender).send(anyString(), anyString(), any());
        apply().andExpect(status().isOk())
                .andExpect(content().string(containsString("Doğrulama e-postası gönderilemedi")));

        doNothing().when(sender).send(anyString(), anyString(), any());
        apply().andExpect(status().isOk())
                .andExpect(content().string(containsString("adresine gönderildi")))
                .andExpect(content().string(not(containsString("sunucu günlüğüne yazılır"))));
    }

    private ResultActions apply() throws Exception {
        return mvc.perform(post("/basvuru").with(csrf()).param("kod", "eposta-hata").param("ad", "E-posta Hata Kurumu")
                .param("algoritma", "ECDSA_P256").param("yetkili", "Ayşe Yılmaz")
                .param("eposta", "yetkili@eposta-hata.example"));
    }
}
