package com.trustlayer.dsv.signature;

import java.time.Instant;

/**
 * İmzaya gömülü RFC 3161 zaman damgasının kontrol sonucu.
 *
 * @param at        damgadaki zaman; damga okunamadıysa null
 * @param authority damgayı veren; doğrulanamadıysa null
 * @param valid     damga bu imzaya ait, sağlam ve tanınan bir TSA'dan mı; değilse zaman kanıtı sayılmaz
 */
public record Timestamp(Instant at, String authority, boolean valid) {
}
