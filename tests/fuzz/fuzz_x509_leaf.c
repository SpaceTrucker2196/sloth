#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "x509_leaf.h"

/* libFuzzer smoke target for the #273 week-1 x509_leaf slice. A
 * certificate decoded from a captured EAP-TLS flight is entirely
 * attacker-controlled DER, so the raw input goes straight to the
 * parser with no framing. x509_leaf_parse() is a pure function (no
 * state across calls), so each input is independent -- unlike
 * fuzz_eap_tls_reassemble.c's accumulating session table. */

static int all_zero(const void *v, size_t n) {
    const uint8_t *p = v;
    for (size_t i = 0; i < n; i++)
        if (p[i]) return 0;
    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    x509_leaf_t out;
    int rc = x509_leaf_parse(data, size, &out);

    if (rc != 1) {
        if (!all_zero(&out, sizeof(out))) abort();
        return 0;
    }
    if (out.san_dns_n > X509_LEAF_MAX_SAN) abort();
    if (out.serial_len > X509_LEAF_MAX_SERIAL) abort();
    if (!out.serial_truncated && out.serial_len == X509_LEAF_MAX_SERIAL &&
        out.serial_len == 0) abort();  /* unreachable combination */
    if (out.has_issuer_cn > 1 || out.has_subject_cn > 1) abort();
    if (out.self_signed > 1) abort();
    for (int i = 0; i < out.san_dns_n; i++)
        if (!memchr(out.san_dns[i], 0, X509_LEAF_MAX_NAME)) abort();
    if (out.has_issuer_cn && !memchr(out.issuer_cn, 0, X509_LEAF_MAX_NAME)) abort();
    if (out.has_subject_cn && !memchr(out.subject_cn, 0, X509_LEAF_MAX_NAME)) abort();
    return 0;
}
