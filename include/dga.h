#ifndef SLOTH_DGA_H
#define SLOTH_DGA_H

/* Domain Generation Algorithm (DGA) heuristic.
 *
 * Most DGA-style malware C2 domains have:
 *   - long random-looking left label (10+ chars; shorter is never
 *     scored, which is also why Conficker is out of reach)
 *   - few vowels, long consonant runs (kjxbqvz...), or dense digits
 *   - entropy close to the log2(len) ceiling for their length
 *
 * Real human-readable hostnames look very different. This function
 * gives a conservative yes/no — false positives are kept low at the
 * cost of missing dictionary-based DGAs. Since #225 a trigram model
 * over registered names (sloth-comint's domain-ngrams pack) catches the
 * randoms with an ordinary vowel ratio that #222 let through. The
 * scoring, the constants and what they do not catch are in src/dga.c. */

#include <stdint.h>

/* The trigram table's layout: one count per trigram over these 39
 * symbols, the first slowest. '^' is a label's start, '$' its end.
 * tools/intel_read.h's IR_NG_* says the same for the generator. */
#define DGA_NG_NSYM   39
#define DGA_NG_START  37
#define DGA_NG_END    38
#define DGA_NG_CELLS  (DGA_NG_NSYM * DGA_NG_NSYM * DGA_NG_NSYM)

/* Return 1 if `qname` looks like a DGA-generated domain; 0 otherwise.
 * NULL / empty / very short names always return 0. The floor is 10
 * characters on the leftmost label, applied per `-`-separated piece
 * (the header said 8 from the first commit to #222; the code has
 * always said 10). */
int dga_is_suspicious(const char *qname);

/* Compute the Shannon entropy of the leftmost label of `qname` in
 * bits-per-character. Exposed for tests + visualisation. Returns 0.0
 * for NULL / empty input. */
double dga_label_entropy(const char *qname);

/* The table the score reads: the built-in one from the pack, another of
 * DGA_NG_CELLS counts, or NULL for none, when the score is #222's five
 * signals alone. For tests; not thread-safe against a running score. */
void            dga_set_ngrams(const uint32_t *table);
const uint32_t *dga_ngrams_builtin(void);

#endif /* SLOTH_DGA_H */
