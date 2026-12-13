#include "x509_leaf.h"
#include <string.h>

/* Contract in x509_leaf.h. Every TLV read is bounds-checked against the
 * buffer actually supplied -- the DER comes from whatever answered an
 * EAP-TLS/PEAP/TTLS handshake, so none of it is trusted. There is no
 * recursive descent anywhere below: X.509's nesting is fixed and
 * shallow by schema, so every level is reached by a bounded loop over
 * siblings, never by recursing on attacker-controlled depth. */

typedef struct {
    uint8_t tag;
    size_t  hdr_len;      /* bytes of tag + length                 */
    size_t  content_len;  /* bytes of the value, right after hdr   */
} tlv_t;

/* Reads one definite-length DER TLV at buf[0..buf_len). On success,
 * t->hdr_len + t->content_len <= buf_len always holds, so the caller
 * can advance by that sum without a further bounds check. Rejects
 * indefinite length (0x80), the reserved length byte 0xFF, and a
 * long-form length that a short-form byte could have carried -- DER
 * (unlike BER) requires the minimal encoding, and accepting the
 * non-canonical form would make a byte-for-byte self-signed compare
 * unreliable for no benefit, since every real X.509 cert is DER. */
static int der_tlv(const uint8_t *buf, size_t buf_len, tlv_t *t) {
    if (buf_len < 2) return 0;
    uint8_t tag = buf[0];
    uint8_t first_len = buf[1];
    size_t hdr, content_len;

    if (first_len < 0x80) {
        hdr = 2;
        content_len = first_len;
    } else if (first_len == 0x80 || first_len == 0xFF) {
        return 0;
    } else {
        unsigned nbytes = (unsigned)(first_len & 0x7F);
        if (nbytes > sizeof(size_t) || buf_len < 2u + nbytes) return 0;
        size_t v = 0;
        for (unsigned i = 0; i < nbytes; i++) v = (v << 8) | buf[2 + i];
        if (v < 0x80) return 0;   /* non-minimal: not DER */
        hdr = 2 + nbytes;
        content_len = v;
    }

    if (content_len > buf_len - hdr) return 0;
    t->tag = tag;
    t->hdr_len = hdr;
    t->content_len = content_len;
    return 1;
}

static const uint8_t OID_CN[3]  = { 0x55, 0x04, 0x03 };  /* 2.5.4.3  commonName  */
static const uint8_t OID_SAN[3] = { 0x55, 0x1D, 0x11 };  /* 2.5.29.17 subjectAltName */

/* Name ::= RDNSequence ::= SEQUENCE OF RelativeDistinguishedName
 * RelativeDistinguishedName ::= SET OF AttributeTypeAndValue
 * AttributeTypeAndValue ::= SEQUENCE { type OBJECT IDENTIFIER, value ANY }
 * Fills out_buf (NUL-terminated, clamped to X509_LEAF_MAX_NAME-1) and
 * sets *has from the first commonName attribute found; later ones, if
 * any, are left alone rather than overwriting it. */
static void extract_cn(const uint8_t *buf, size_t len,
                       char out_buf[X509_LEAF_MAX_NAME], uint8_t *has) {
    size_t pos = 0;
    while (pos < len) {
        tlv_t rdn;
        if (!der_tlv(buf + pos, len - pos, &rdn) || rdn.tag != 0x31) return;
        size_t rdn_total = rdn.hdr_len + rdn.content_len;

        size_t qpos = 0;
        const uint8_t *q = buf + pos + rdn.hdr_len;
        size_t qlen = rdn.content_len;
        while (qpos < qlen) {
            tlv_t atv;
            if (!der_tlv(q + qpos, qlen - qpos, &atv) || atv.tag != 0x30) break;
            const uint8_t *r = q + qpos + atv.hdr_len;
            size_t rlen = atv.content_len;

            tlv_t oid;
            if (!*has && der_tlv(r, rlen, &oid) && oid.tag == 0x06 &&
                oid.content_len == 3 &&
                memcmp(r + oid.hdr_len, OID_CN, 3) == 0) {
                size_t voff = oid.hdr_len + oid.content_len;
                tlv_t val;
                if (voff <= rlen && der_tlv(r + voff, rlen - voff, &val)) {
                    size_t n = val.content_len;
                    if (n > X509_LEAF_MAX_NAME - 1) n = X509_LEAF_MAX_NAME - 1;
                    memcpy(out_buf, r + voff + val.hdr_len, n);
                    out_buf[n] = '\0';
                    *has = 1;
                }
            }
            qpos += atv.hdr_len + atv.content_len;
        }
        pos += rdn_total;
    }
}

/* GeneralNames ::= SEQUENCE OF GeneralName; dNSName is [2] IMPLICIT
 * IA5String (context, primitive, tag 2 -> 0x82). Other GeneralName
 * choices are skipped. */
static void parse_san(const uint8_t *buf, size_t len, x509_leaf_t *out) {
    tlv_t seq;
    if (!der_tlv(buf, len, &seq) || seq.tag != 0x30) return;
    size_t pos = 0;
    const uint8_t *p = buf + seq.hdr_len;
    size_t left = seq.content_len;
    while (pos < left && out->san_dns_n < X509_LEAF_MAX_SAN) {
        tlv_t gn;
        if (!der_tlv(p + pos, left - pos, &gn)) return;
        if (gn.tag == 0x82) {
            size_t n = gn.content_len;
            if (n > X509_LEAF_MAX_NAME - 1) n = X509_LEAF_MAX_NAME - 1;
            memcpy(out->san_dns[out->san_dns_n], p + pos + gn.hdr_len, n);
            out->san_dns[out->san_dns_n][n] = '\0';
            out->san_dns_n++;
        }
        pos += gn.hdr_len + gn.content_len;
    }
}

/* Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE,
 * extnValue OCTET STRING }. extnValue's bytes are themselves a DER
 * encoding (here, GeneralNames, when extnID is subjectAltName). */
static void parse_one_extension(const uint8_t *buf, size_t len, x509_leaf_t *out) {
    tlv_t oid;
    if (!der_tlv(buf, len, &oid) || oid.tag != 0x06) return;
    int is_san = oid.content_len == 3 &&
                memcmp(buf + oid.hdr_len, OID_SAN, 3) == 0;

    size_t pos = oid.hdr_len + oid.content_len;
    if (pos > len) return;

    tlv_t next;
    if (pos < len && der_tlv(buf + pos, len - pos, &next) && next.tag == 0x01)
        pos += next.hdr_len + next.content_len;
    if (pos > len) return;

    if (pos >= len || !der_tlv(buf + pos, len - pos, &next) || next.tag != 0x04)
        return;
    if (is_san) parse_san(buf + pos + next.hdr_len, next.content_len, out);
}

/* extensions ::= SEQUENCE OF Extension (the content of the [3] wrapper,
 * already unwrapped by the caller). */
static void parse_extensions(const uint8_t *buf, size_t len, x509_leaf_t *out) {
    tlv_t seq;
    if (!der_tlv(buf, len, &seq) || seq.tag != 0x30) return;
    size_t pos = 0;
    const uint8_t *p = buf + seq.hdr_len;
    size_t left = seq.content_len;
    while (pos < left) {
        tlv_t ext;
        if (!der_tlv(p + pos, left - pos, &ext) || ext.tag != 0x30) return;
        parse_one_extension(p + pos + ext.hdr_len, ext.content_len, out);
        pos += ext.hdr_len + ext.content_len;
    }
}

/* Days since the Unix epoch for a proleptic-Gregorian civil date.
 * Howard Hinnant's algorithm (public domain,
 * http://howardhinnant.github.io/date_algorithms.html); correct for
 * every date an X.509 Time field can hold. */
static int64_t days_from_civil(int64_t y, int m, int d) {
    y -= (m <= 2);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (unsigned)((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1);
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

/* Time ::= CHOICE { utcTime UTCTime, generalTime GeneralizedTime }.
 * DER requires seconds present and the 'Z' suffix in both forms, so
 * only the one exact length each allows is accepted; anything else
 * (fractional seconds, a UTC offset instead of 'Z') is refused rather
 * than guessed at. */
static int parse_time_value(const uint8_t *buf, size_t len, uint8_t tag,
                            int64_t *out_secs) {
    int year, mon, day, hour, min, sec;
    if (tag == 0x17) {
        if (len != 13 || buf[12] != 'Z') return 0;
        for (int i = 0; i < 12; i++) if (buf[i] < '0' || buf[i] > '9') return 0;
        int yy = (buf[0] - '0') * 10 + (buf[1] - '0');
        year = yy >= 50 ? 1900 + yy : 2000 + yy;
        mon  = (buf[2] - '0') * 10 + (buf[3] - '0');
        day  = (buf[4] - '0') * 10 + (buf[5] - '0');
        hour = (buf[6] - '0') * 10 + (buf[7] - '0');
        min  = (buf[8] - '0') * 10 + (buf[9] - '0');
        sec  = (buf[10] - '0') * 10 + (buf[11] - '0');
    } else if (tag == 0x18) {
        if (len != 15 || buf[14] != 'Z') return 0;
        for (int i = 0; i < 14; i++) if (buf[i] < '0' || buf[i] > '9') return 0;
        year = (buf[0] - '0') * 1000 + (buf[1] - '0') * 100 +
               (buf[2] - '0') * 10 + (buf[3] - '0');
        mon  = (buf[4] - '0') * 10 + (buf[5] - '0');
        day  = (buf[6] - '0') * 10 + (buf[7] - '0');
        hour = (buf[8] - '0') * 10 + (buf[9] - '0');
        min  = (buf[10] - '0') * 10 + (buf[11] - '0');
        sec  = (buf[12] - '0') * 10 + (buf[13] - '0');
    } else {
        return 0;
    }
    if (mon < 1 || mon > 12 || day < 1 || day > 31 ||
        hour > 23 || min > 59 || sec > 60)
        return 0;
    *out_secs = days_from_civil(year, mon, day) * 86400 +
                hour * 3600 + min * 60 + sec;
    return 1;
}

/* Validity ::= SEQUENCE { notBefore Time, notAfter Time }. Returns 0
 * only on a structural failure (the field itself is mandatory); a
 * Time value in an unrecognised form leaves has_validity at 0 without
 * failing the whole certificate. */
static int parse_validity(const uint8_t *buf, size_t len, x509_leaf_t *out) {
    tlv_t seq;
    if (!der_tlv(buf, len, &seq) || seq.tag != 0x30) return 0;
    const uint8_t *p = buf + seq.hdr_len;
    size_t left = seq.content_len;

    tlv_t nb;
    if (!der_tlv(p, left, &nb)) return 0;
    size_t adv = nb.hdr_len + nb.content_len;
    if (adv > left) return 0;

    tlv_t na;
    if (!der_tlv(p + adv, left - adv, &na)) return 0;

    int64_t nbv = 0, nav = 0;
    if (parse_time_value(p + nb.hdr_len, nb.content_len, nb.tag, &nbv) &&
        parse_time_value(p + adv + na.hdr_len, na.content_len, na.tag, &nav)) {
        out->not_before = nbv;
        out->not_after  = nav;
        out->has_validity = 1;
    }
    return 1;
}

/* subjectPublicKeyInfo, the two optional unique IDs, and extensions --
 * everything after subject. Best-effort and silent on any structural
 * trouble: none of these fields are required for the module's
 * contract once subject has already parsed. */
static void walk_tail(const uint8_t *buf, size_t len, x509_leaf_t *out) {
    tlv_t t;
    if (!der_tlv(buf, len, &t) || t.tag != 0x30) return;   /* SPKI */
    size_t adv = t.hdr_len + t.content_len;
    if (adv > len) return;
    buf += adv; len -= adv;

    if (der_tlv(buf, len, &t) && t.tag == 0x81) {          /* issuerUniqueID */
        adv = t.hdr_len + t.content_len;
        if (adv > len) return;
        buf += adv; len -= adv;
    }
    if (der_tlv(buf, len, &t) && t.tag == 0x82) {          /* subjectUniqueID */
        adv = t.hdr_len + t.content_len;
        if (adv > len) return;
        buf += adv; len -= adv;
    }
    if (der_tlv(buf, len, &t) && t.tag == 0xA3)            /* extensions [3] EXPLICIT */
        parse_extensions(buf + t.hdr_len, t.content_len, out);
}

/* Every field is written into a local scratch struct, never directly
 * into *out, so a failure anywhere after the first field has been
 * filled in still leaves *out all-zero on return 0 -- exactly the
 * contract in x509_leaf.h. Copying *out = tmp happens once, at the
 * single success return. */
int x509_leaf_parse(const uint8_t *der, size_t len, x509_leaf_t *out) {
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    if (!der) return 0;

    x509_leaf_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    tlv_t cert;
    if (!der_tlv(der, len, &cert) || cert.tag != 0x30) return 0;

    tlv_t tbs;
    if (!der_tlv(der + cert.hdr_len, cert.content_len, &tbs) || tbs.tag != 0x30)
        return 0;
    const uint8_t *p = der + cert.hdr_len + tbs.hdr_len;
    size_t left = tbs.content_len;

    /* optional version [0] EXPLICIT INTEGER, default v1 (absent) */
    tlv_t t;
    if (!der_tlv(p, left, &t)) return 0;
    if (t.tag == 0xA0) {
        size_t adv = t.hdr_len + t.content_len;
        if (adv > left) return 0;
        p += adv; left -= adv;
        if (!der_tlv(p, left, &t)) return 0;
    }

    /* serialNumber INTEGER (mandatory) */
    if (t.tag != 0x02) return 0;
    {
        size_t n = t.content_len;
        tmp.serial_truncated = n > X509_LEAF_MAX_SERIAL;
        if (n > X509_LEAF_MAX_SERIAL) n = X509_LEAF_MAX_SERIAL;
        memcpy(tmp.serial, p + t.hdr_len, n);
        tmp.serial_len = (uint8_t)n;
    }
    {
        size_t adv = t.hdr_len + t.content_len;
        if (adv > left) return 0;
        p += adv; left -= adv;
    }

    /* signature AlgorithmIdentifier SEQUENCE (mandatory, skipped) */
    if (!der_tlv(p, left, &t) || t.tag != 0x30) return 0;
    {
        size_t adv = t.hdr_len + t.content_len;
        if (adv > left) return 0;
        p += adv; left -= adv;
    }

    /* issuer Name SEQUENCE (mandatory) */
    if (!der_tlv(p, left, &t) || t.tag != 0x30) return 0;
    const uint8_t *issuer_tlv = p;
    size_t issuer_tlv_size = t.hdr_len + t.content_len;
    if (issuer_tlv_size > left) return 0;
    extract_cn(p + t.hdr_len, t.content_len, tmp.issuer_cn, &tmp.has_issuer_cn);
    p += issuer_tlv_size; left -= issuer_tlv_size;

    /* validity SEQUENCE (mandatory) */
    if (!der_tlv(p, left, &t)) return 0;
    {
        size_t vsize = t.hdr_len + t.content_len;
        if (vsize > left) return 0;
        if (!parse_validity(p, vsize, &tmp)) return 0;
        p += vsize; left -= vsize;
    }

    /* subject Name SEQUENCE (mandatory) */
    if (!der_tlv(p, left, &t) || t.tag != 0x30) return 0;
    size_t subject_tlv_size = t.hdr_len + t.content_len;
    if (subject_tlv_size > left) return 0;
    extract_cn(p + t.hdr_len, t.content_len, tmp.subject_cn, &tmp.has_subject_cn);

    tmp.self_signed = issuer_tlv_size == subject_tlv_size &&
                      memcmp(issuer_tlv, p, issuer_tlv_size) == 0;

    p += subject_tlv_size; left -= subject_tlv_size;

    walk_tail(p, left, &tmp);
    *out = tmp;
    return 1;
}
