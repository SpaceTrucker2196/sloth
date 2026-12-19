#include "eap_cert_verdict.h"
#include <string.h>

/* Contract in eap_cert_verdict.h. No output of any kind, same rule as
 * eap_session.c and its two siblings -- nothing here may leave
 * through anything but eap_cert_check(). */

static int bssid_allow_listed(const uint8_t bssid[6],
                              const eap_baseline_t *b) {
    for (int i = 0; i < b->allow_n; i++)
        if (memcmp(bssid, b->bssid_allow[i], 6) == 0) return 1;
    return 0;
}

static int san_overlap(const sloth_eap_session_t *sess,
                       const eap_baseline_t *b) {
    for (int i = 0; i < sess->san_dns_n; i++)
        for (int j = 0; j < b->san_n; j++)
            if (strcmp(sess->san_dns[i], b->san_dns[j]) == 0) return 1;
    return 0;
}

void eap_cert_check(const sloth_eap_session_t *sess,
                    const eap_baseline_t *baseline,
                    eap_cert_check_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!sess) return;
    if (!sess->have_cert || !baseline) return;

    if (baseline->subject_cn[0] || baseline->san_n > 0) {
        int cn_match = sess->has_subject_cn &&
                       baseline->subject_cn[0] &&
                       strcmp(sess->subject_cn, baseline->subject_cn) == 0;
        int san_match = san_overlap(sess, baseline);
        if (!cn_match && !san_match &&
            !bssid_allow_listed(sess->bssid, baseline))
            out->cn_mismatch = 1;
    }

    if (sess->self_signed) out->self_signed = 1;
}
