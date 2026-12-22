package com.trustlayer.dsv;

import org.springframework.boot.SpringApplication;
import com.trustlayer.dsv.arac.KurumAraci;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class DigitalSignatureVerifierApplication {

	public static void main(String[] args) {
		// Kurumun kendi bilgisayarında: sunucu açılmadan anahtar üretimi ve imzalama.
		if (KurumAraci.handles(args)) {
			System.exit(KurumAraci.run(args));
		}
		SpringApplication.run(DigitalSignatureVerifierApplication.class, args);
	}

}
