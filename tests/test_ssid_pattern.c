#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include "runner.h"
#include "ssid_pattern.h"

/* tests/test_ssid_pattern.c - owner-defined SSID patterns (#264,
 * src/ssid_pattern.h). Every name here is invented. */

static int hit(const char *pat, const char *ssid) {
    ssidpat_t p;
    if (ssidpat_parse(&p, pat, NULL) != SSIDPAT_OK) return -1;
    return ssidpat_match(&p, (const uint8_t *)ssid, strlen(ssid), NULL);
}

static int err(const char *pat) {
    ssidpat_t p;
    return (int)ssidpat_parse(&p, pat, NULL);
}

static void test_plain_text_is_a_prefix(void) {
    ASSERT_EQ(hit("Heron", "Heron"), 1);
    ASSERT_EQ(hit("Heron", "Heron-5G"), 1);
    ASSERT_EQ(hit("Heron", "Hero"), 0);
    ASSERT_EQ(hit("Heron", "My Heron"), 0);
    ASSERT_EQ(hit("Heron", "heron"), 0);       /* case counts */
    ASSERT_EQ(hit("He", ""), 0);
}

static void test_star(void) {
    ASSERT_EQ(hit("He*n", "Heron"), 1);
    ASSERT_EQ(hit("He*n", "Hen"), 1);          /* the empty run */
    ASSERT_EQ(hit("He*n", "Heron2"), 0);       /* the whole name */
    ASSERT_EQ(hit("He*", "He"), 1);
    ASSERT_EQ(hit("*on", "Heron"), 1);
    ASSERT_EQ(hit("*on", "Herons"), 0);
    ASSERT_EQ(hit("*ro*", "Heron"), 1);
    ASSERT_EQ(hit("*ro*", "Henon"), 0);
    ASSERT_EQ(hit("*ab*ac", "ababac"), 1);     /* retries the last star */
    ASSERT_EQ(hit("a*ab", "aaab"), 1);
    ASSERT_EQ(hit("a**b", "ab"), 1);
    ASSERT_EQ(hit("ab***", "ab"), 1);
}

static void test_question_mark(void) {
    ASSERT_EQ(hit("He?on", "Heron"), 1);
    ASSERT_EQ(hit("He?on", "Heon"), 0);
    ASSERT_EQ(hit("ab?", "ab"), 0);
    ASSERT_EQ(hit("ab?", "abc"), 1);
    ASSERT_EQ(hit("ab?", "abcd"), 0);          /* the whole name */
    ASSERT_EQ(hit("?ab", "xab"), 1);
    ASSERT_EQ(hit("ab?*", "ab"), 0);
    ASSERT_EQ(hit("ab?*", "abcdef"), 1);
    ASSERT_EQ(hit("*?ab", "ab"), 0);
    ASSERT_EQ(hit("a?b", "a?b"), 1);
    ASSERT_EQ(hit("a?b", "a*b"), 1);
}

/* One character, not one octet: e-acute is C3 A9. */
static void test_characters_are_utf8(void) {
    ASSERT_EQ(hit("Caf?", "Caf\xc3\xa9"), 1);
    ASSERT_EQ(hit("Caf??", "Caf\xc3\xa9"), 0);
    ASSERT_EQ(hit("Caf\xc3\xa9", "Caf\xc3\xa9 2"), 1);
    ASSERT_EQ(hit("*\xc3\xa9\xc3\xa9*", "x\xc3\xa9\xc3\xa9y"), 1);
    ASSERT_EQ(hit("*?ab", "\xc3\xa9" "ab"), 1);
    ASSERT_EQ(err("\xc3\xa9"), SSIDPAT_EFIXED);     /* one character */
    ASSERT_EQ(err("\xc3\xa9\xc3\xa9"), SSIDPAT_OK);
    /* not UTF-8 in the SSID: one octet each, and the literal after a
     * stray lead octet is still found */
    ASSERT_EQ(hit("ab?cd", "ab\xff" "cd"), 1);
    ASSERT_EQ(hit("ab?cd", "ab\xff\xfe" "cd"), 0);
    ASSERT_EQ(hit("*\xc3\xa9z", "\xe2\xc3\xa9z"), 1);
    ASSERT_EQ(hit("ab*", "ab\xe2\x82"), 1);         /* cut short */
}

static void test_two_fixed_characters(void) {
    ASSERT_EQ(err(""), SSIDPAT_EFIXED);
    ASSERT_EQ(err("a"), SSIDPAT_EFIXED);
    ASSERT_EQ(err("*"), SSIDPAT_EFIXED);
    ASSERT_EQ(err("?*?*?"), SSIDPAT_EFIXED);
    ASSERT_EQ(err("*a*"), SSIDPAT_EFIXED);
    ASSERT_EQ(err("a?"), SSIDPAT_EFIXED);
    ASSERT_EQ(err("ab"), SSIDPAT_OK);
    ASSERT_EQ(err("*a*b*"), SSIDPAT_OK);
}

static void test_text_refused(void) {
    ASSERT_EQ(err("ab\x01"), SSIDPAT_ETEXT);
    ASSERT_EQ(err("ab\n"), SSIDPAT_ETEXT);
    ASSERT_EQ(err("ab\x7f"), SSIDPAT_ETEXT);
    ASSERT_EQ(err("ab\xff"), SSIDPAT_ETEXT);
    ASSERT_EQ(err("ab\xc0\xaf"), SSIDPAT_ETEXT);        /* overlong */
    ASSERT_EQ(err("ab\xe2\x80\xae"), SSIDPAT_ETEXT);    /* U+202E */
    ASSERT_EQ(err("ab\xc3"), SSIDPAT_ETEXT);            /* cut short */
}

static void test_lengths(void) {
    char t[SSIDPAT_TEXT_MAX + 8];
    memset(t, '*', sizeof(t));
    t[0] = 'a'; t[1] = 'b';
    t[SSIDPAT_TEXT_MAX] = '\0';
    ASSERT_EQ(err(t), SSIDPAT_OK);
    ASSERT_EQ(hit(t, "abc"), 1);
    t[SSIDPAT_TEXT_MAX] = '*'; t[SSIDPAT_TEXT_MAX + 1] = '\0';
    ASSERT_EQ(err(t), SSIDPAT_ELEN);

    memset(t, 'a', sizeof(t));
    t[32] = '\0';
    ASSERT_EQ(err(t), SSIDPAT_OK);
    ASSERT_EQ(hit(t, t), 1);
    t[32] = 'a'; t[33] = '\0';
    ASSERT_EQ(err(t), SSIDPAT_ENEVER);
    t[32] = '?';
    ASSERT_EQ(err(t), SSIDPAT_ENEVER);
    t[32] = '*';
    ASSERT_EQ(err(t), SSIDPAT_OK);
}

static void test_label(void) {
    ssidpat_t p, zero;
    memset(&zero, 0, sizeof(zero));
    ASSERT_EQ(ssidpat_parse(&p, "ab", "Van"), SSIDPAT_OK);
    ASSERT_STR(p.label, "Van");
    ASSERT_EQ(ssidpat_parse(&p, "ab", "123456789012345678901234"), SSIDPAT_OK);
    ASSERT_EQ((int)strlen(p.label), SSIDPAT_LABEL_MAX);
    ASSERT_EQ(ssidpat_parse(&p, "ab", "1234567890123456789012345"), SSIDPAT_ELEN);
    ASSERT_EQ(memcmp(&p, &zero, sizeof(p)), 0);     /* nothing left behind */
    ASSERT_EQ(ssidpat_parse(&p, "a", "Van"), SSIDPAT_EFIXED);
    ASSERT_EQ(memcmp(&p, &zero, sizeof(p)), 0);
    ASSERT_EQ(ssidpat_parse(&p, "ab", "x\ny"), SSIDPAT_ETEXT);
    ASSERT_EQ(ssidpat_parse(&p, NULL, "x"), SSIDPAT_EARG);
    ASSERT_EQ(ssidpat_parse(NULL, "ab", "x"), SSIDPAT_EARG);
}

static void test_ssid_limits(void) {
    ssidpat_t p, zero;
    uint8_t s[64];
    memset(&zero, 0, sizeof(zero));
    memset(s, 'a', sizeof(s));
    ASSERT_EQ(ssidpat_parse(&p, "aa*", NULL), SSIDPAT_OK);
    ASSERT_EQ(ssidpat_match(&p, s, 32, NULL), 1);
    ASSERT_EQ(ssidpat_match(&p, s, 33, NULL), 0);
    ASSERT_EQ(ssidpat_match(&p, s, 0, NULL), 0);
    ASSERT_EQ(ssidpat_match(&p, NULL, 2, NULL), 0);
    ASSERT_EQ(ssidpat_match(NULL, s, 2, NULL), 0);
    ASSERT_EQ(ssidpat_match(&zero, s, 2, NULL), 0);
    s[2] = 0;                           /* a NUL is an octet like any */
    ASSERT_EQ(ssidpat_match(&p, s, 4, NULL), 1);
    memset(s, 0, sizeof(s));            /* the hidden form */
    ASSERT_EQ(ssidpat_match(&p, s, 8, NULL), 0);
}

static void test_list(void) {
    ssidpat_list_t l, was;
    char t[8];
    memset(&l, 0, sizeof(l));
    ASSERT_EQ(ssidpat_find(&l, (const uint8_t *)"zz0", 3), -1);
    for (int i = 0; i < SSIDPAT_MAX; i++) {
        snprintf(t, sizeof(t), "zz%d", i);
        ASSERT_EQ(ssidpat_add(&l, t, "n"), SSIDPAT_OK);
    }
    was = l;
    ASSERT_EQ(ssidpat_add(&l, "more", NULL), SSIDPAT_EFULL);
    ASSERT_EQ(ssidpat_add(&l, "zz3", NULL), SSIDPAT_EDUP);
    ASSERT_EQ(ssidpat_add(&l, "z", NULL), SSIDPAT_EFIXED);
    ASSERT_EQ(ssidpat_add(NULL, "zz", NULL), SSIDPAT_EARG);
    ASSERT_EQ(memcmp(&l, &was, sizeof(l)), 0);
    ASSERT_EQ(ssidpat_find(&l, (const uint8_t *)"zz5x", 4), 5);
    ASSERT_EQ(ssidpat_find(&l, (const uint8_t *)"zz9", 3), -1);
    ASSERT_EQ(ssidpat_find(NULL, (const uint8_t *)"zz1", 3), -1);
}

/* Counted in loop steps and not in time: a busy host cannot fail it. */
static void test_hostile_input_is_bounded(void) {
    char t[SSIDPAT_TEXT_MAX + 1];
    uint8_t s[SSIDPAT_SSID_MAX];
    ssidpat_t p;
    unsigned st = 0;
    memset(s, 'a', sizeof(s));
    for (int i = 0; i < 30; i++) { t[2 * i] = '*'; t[2 * i + 1] = 'a'; }
    strcpy(t + 60, "*b");
    ASSERT_EQ(ssidpat_parse(&p, t, NULL), SSIDPAT_OK);
    ASSERT_EQ(ssidpat_match(&p, s, sizeof(s), &st), 0);
    ASSERT_GT((int)st, 30);
    ASSERT_GT(200, (int)st);
    ASSERT_EQ(ssidpat_parse(&p, "*aaaaaaaaaaaaaaab", NULL), SSIDPAT_OK);
    ASSERT_EQ(ssidpat_match(&p, s, sizeof(s), &st), 0);
    ASSERT_GT((int)st, 200);            /* the quadratic case */
    ASSERT_GT(SSIDPAT_STEPS_MAX, (int)st);
}

/* A second, naive matcher over characters, for names of a and b. */
static int naive(const char *p, const char *s) {
    if (!*p) return !*s;
    if (*p == '*') return naive(p + 1, s) || (*s && naive(p, s + 1));
    return *s && (*p == '?' || *p == *s) && naive(p + 1, s + 1);
}

static void test_agrees_with_a_naive_matcher(void) {
    static const char alpha[] = "ab*?";
    int bad = 0, checked = 0;
    for (int v = 0; v < 4096; v++) {            /* every 6-octet pattern */
        char pat[7];
        for (int i = 0, w = v; i < 6; i++, w /= 4) pat[i] = alpha[w % 4];
        pat[6] = '\0';
        if (!strpbrk(pat, "*?") || err(pat) != SSIDPAT_OK) continue;
        for (int n = 1; n <= 6; n++)
            for (int m = 0; m < (1 << n); m++) {
                char s[7] = {0};
                for (int i = 0; i < n; i++) s[i] = (m >> i & 1) ? 'b' : 'a';
                checked++;
                bad += hit(pat, s) != naive(pat, s);
            }
    }
    ASSERT_GT(checked, 100000);
    ASSERT_EQ(bad, 0);
}

/* ── Privacy ────────────────────────────────────────────────────── */

static int file_names(const char *path, const char *needle) {
    char line[1024];
    FILE *f = fopen(path, "r");
    int found = 0;
    if (!f) return 0;
    while (!found && fgets(line, sizeof(line), f))
        found = strstr(line, needle) != NULL;
    fclose(f);
    return found;
}

/* A pattern cannot leave through a module with no output. */
static void test_module_performs_no_output(void) {
    static const char *const no[] = { "stdio.h", "printf", "fputs", "syslog",
                                      "unistd.h", "open(", "jsonl", "db.h" };
    const char *src = "src/ssid_pattern.c";
    ASSERT_EQ(file_names(src, "ssidpat_match"), 1);     /* the file was read */
    for (size_t i = 0; i < sizeof(no) / sizeof(no[0]); i++)
        ASSERT_EQ(file_names(src, no[i]), 0);
}

/* The files that may name the module, now that it is wired (#264,
 * owner ruling 2026-12-14): the watch list, its rule and the flag. A
 * pattern is personal, so a new caller is a privacy decision; it is
 * added here on purpose or the suite fails. */
static int may_name(const char *path) {
    static const char *const ok[] = { "src/ssid_pattern.c", "src/ssid_pattern.h",
                                      "src/ssid_watch.c", "src/ssid_watch.h",
                                      "src/alerts/rules_twin.c", "src/alerts/rules.h",
                                      "src/alerts/rules_table.c", "src/main.c" };
    for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++)
        if (!strcmp(path, ok[i])) return 1;
    return 0;
}

static int dir_hits(const char *d, int *allowed) {
    DIR *dir = opendir(d);
    struct dirent *de;
    int hits = 0;
    if (!dir) { hits = 1; return hits; }
    while ((de = readdir(dir)) != NULL) {
        char path[512];
        size_t n = strlen(de->d_name);
        if (n < 3 || (strcmp(de->d_name + n - 2, ".c") &&
                      strcmp(de->d_name + n - 2, ".h"))) continue;
        snprintf(path, sizeof(path), "%s/%s", d, de->d_name);
        if (!(file_names(path, "ssidpat_") || file_names(path, "ssid_pattern") ||
              file_names(path, "ssid_watch"))) continue;
        if (may_name(path)) ++*allowed; else hits++;
    }
    closedir(dir);
    return hits;
}

static void test_only_the_watch_calls_the_module(void) {
    static const char *const dirs[] = { "include", "src", "src/capture", "src/rf",
                                        "src/platform", "src/alerts", "src/views" };
    int allowed = 0;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        ASSERT_EQ(dir_hits(dirs[i], &allowed), 0);
    ASSERT_EQ(allowed, 8);
}

void run_ssid_pattern_tests(void) {
    TEST_SUITE("ssid_pattern: owner-defined SSID patterns (#264)");
    RUN_TEST(test_plain_text_is_a_prefix);
    RUN_TEST(test_star);
    RUN_TEST(test_question_mark);
    RUN_TEST(test_characters_are_utf8);
    RUN_TEST(test_two_fixed_characters);
    RUN_TEST(test_text_refused);
    RUN_TEST(test_lengths);
    RUN_TEST(test_label);
    RUN_TEST(test_ssid_limits);
    RUN_TEST(test_list);
    RUN_TEST(test_hostile_input_is_bounded);
    RUN_TEST(test_agrees_with_a_naive_matcher);
    RUN_TEST(test_module_performs_no_output);
    RUN_TEST(test_only_the_watch_calls_the_module);
}
