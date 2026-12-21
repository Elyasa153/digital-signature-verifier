package com.trustlayer.dsv.web;

import java.io.IOException;
import java.io.InputStream;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import com.trustlayer.dsv.tsa.TimestampAuthority;

/** RFC 3161 §3.4 HTTP uç noktası; herhangi bir istemci (ör. {@code openssl ts}) damga alabilir. */
@RestController
class TimestampController {

    /** İstek yalnız bir özet taşır; gerçek istekler 100 bayt civarında. */
    private static final int MAX_REQUEST = 4096;

    private final TimestampAuthority tsa;

    TimestampController(TimestampAuthority tsa) {
        this.tsa = tsa;
    }

    @PostMapping(path = "/tsa", consumes = "application/timestamp-query")
    ResponseEntity<byte[]> stamp(InputStream body) throws IOException {
        byte[] request = body.readNBytes(MAX_REQUEST + 1);
        if (request.length > MAX_REQUEST) {
            return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE).build();
        }
        return ResponseEntity.ok().contentType(MediaType.parseMediaType("application/timestamp-reply"))
                .body(tsa.respond(request));
    }
}
