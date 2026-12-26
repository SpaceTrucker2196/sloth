#include <stddef.h>
#include <string.h>

#include "eap_cert_default.h"

/* Contract and full provenance discussion in eap_cert_default.h.
 * Two rows, both unverified (documentation-sourced, no rig capture),
 * both from the one real shared script lineage the research found:
 * FreeRADIUS's raddb/certs/bootstrap, vendored unmodified into
 * hostapd-wpe. */
static const eap_default_cn_t DEFAULT_CN_TABLE[] = {
    { "Example Certificate Authority",
      "FreeRADIUS raddb/certs/bootstrap CA default CN (O \"Example "
      "Inc.\"), vendored unmodified into hostapd-wpe's own "
      "hostapd/certs/bootstrap; corroborated by a Red Hat Bugzilla "
      "report of a stock FreeRADIUS bootstrap run producing the same "
      "CA CN",
      1 },
    { "Example Server Certificate",
      "FreeRADIUS raddb/certs/bootstrap server-leaf default CN, same "
      "script lineage as above; reported seen on a connecting iOS "
      "device against an unmodified hostapd-wpe (RSM Security, "
      "\"Evil AP with Spoofed Certs\")",
      1 },
};

#define DEFAULT_CN_ROWS \
    ((int)(sizeof(DEFAULT_CN_TABLE) / sizeof(DEFAULT_CN_TABLE[0])))

int eap_cert_default_table_count(void) { return DEFAULT_CN_ROWS; }

const eap_default_cn_t *eap_cert_default_table_at(int i) {
    return (i >= 0 && i < DEFAULT_CN_ROWS) ? &DEFAULT_CN_TABLE[i] : NULL;
}

const eap_default_cn_t *eap_cert_default_match(const char *cn) {
    if (!cn || !cn[0]) return NULL;
    for (int i = 0; i < DEFAULT_CN_ROWS; i++)
        if (strcmp(cn, DEFAULT_CN_TABLE[i].cn) == 0)
            return &DEFAULT_CN_TABLE[i];
    return NULL;
}
