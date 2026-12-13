#ifndef X509_LEAF_H
#define X509_LEAF_H

#include <stddef.h>
#include <stdint.h>

/* Leaf-only X.509 certificate decode (#273 week 1, the second of the
 * two week-1 modules). WIRED TO NOTHING: no switch, no rule, no
 * record, no call from the capture path; neither daemon links a
 * symbol of it.
 *
 * The sibling module that reassembles a TLS flight across fragmented
 * EAP-TLS/TTLS/PEAP packets hands the caller that complete flight;
 * inside it, a TLS Certificate message (RFC 8446 §4.4.2 /
 * TLS 1.2 RFC 5246 §7.4.2) carries one or more DER-encoded
 * Certificate structures (RFC 5280 §4.1). This module reads only the
 * first (leaf) certificate's TBSCertificate fields that the #273
 * detector design needs: issuer commonName, subject commonName, the
 * subjectAltName extension's dNSName entries (OID 2.5.29.17, RFC 5280
 * §4.2.1.6), the serial number, and validity (notBefore/notAfter). It
 * does not touch subjectPublicKeyInfo, does not verify any signature,
 * does not walk a chain past the first certificate, and does not
 * consult OCSP or a CRL -- same boundary the issue draws for
 * `src/x509_leaf.c`.
 *
 * The parser is hand-rolled DER (ASN.1 Distinguished Encoding Rules,
 * ITU-T X.690): every length is definite-form (DER forbids indefinite
 * length, unlike BER), and every TLV read is bounds-checked against
 * the buffer actually supplied -- the input is attacker-controlled
 * (a cert presented by whatever answered the EAP-TLS/PEAP/TTLS
 * handshake), so a short or malformed buffer must fail, never read or
 * write past its end. There is no recursive descent: the certificate
 * schema's nesting is fixed and shallow, so every field is reached by
 * a bounded sequence of sibling-walks, never unbounded recursion on
 * attacker-controlled nesting depth. */

#define X509_LEAF_MAX_NAME   64   /* commonName / dNSName, NUL-clamped */
#define X509_LEAF_MAX_SAN     8   /* subjectAltName dNSName entries kept */
#define X509_LEAF_MAX_SERIAL 20   /* serialNumber bytes kept (RFC 5280 */
                                   /* §4.1.2.2 recommends <= 20)       */

typedef struct {
    char    issuer_cn[X509_LEAF_MAX_NAME];
    uint8_t has_issuer_cn;
    char    subject_cn[X509_LEAF_MAX_NAME];
    uint8_t has_subject_cn;

    char    san_dns[X509_LEAF_MAX_SAN][X509_LEAF_MAX_NAME];
    uint8_t san_dns_n;

    uint8_t serial[X509_LEAF_MAX_SERIAL];
    uint8_t serial_len;        /* 0 if the field itself was absent     */
    uint8_t serial_truncated;  /* the DER INTEGER held more than this  */

    int64_t not_before;        /* Unix seconds UTC; 0 if unparsed      */
    int64_t not_after;
    uint8_t has_validity;

    uint8_t self_signed;       /* issuer Name DER bytes == subject's   */
} x509_leaf_t;

/* Parses the first certificate at the front of der[0..len). Zeroes
 * *out first, then fills in whatever fields the certificate's
 * TBSCertificate actually carries. Returns 1 when the mandatory
 * structure down to and including the subject Name parses (the
 * minimum this module can say anything useful about); 0 on any
 * structural failure (truncated buffer, a tag or length that does not
 * fit, a SEQUENCE that is not a SEQUENCE where one is required), with
 * *out left zeroed. A certificate that parses this far but is missing
 * an optional field (no extensions, no commonName in one Name) is
 * still a 1, with that field's has_* flag left at 0.
 *
 * Only the leaf: if der holds more than one certificate back-to-back
 * (a chain), bytes after the first are not read. */
int x509_leaf_parse(const uint8_t *der, size_t len, x509_leaf_t *out);

#endif /* X509_LEAF_H */
