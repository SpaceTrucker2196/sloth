#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "runner.h"
#include "ssid_watch.h"

/* tests/test_ssid_watch.c - the owner's SSID watch list file (#264,
 * src/ssid_watch.h). Every name here is invented. */

static char g_path[256];

static const char *put(const char *body, size_t len, mode_t mode) {
    const char *t = getenv("TMPDIR");
    snprintf(g_path, sizeof(g_path), "%s/sloth_ssidwatch_%ld.txt",
             t && t[0] ? t : "/tmp", (long)getpid());
    unlink(g_path);
    FILE *f = fopen(g_path, "w");
    if (!f) return g_path;
    fwrite(body, 1, len, f);
    fclose(f);
    chmod(g_path, mode);
    return g_path;
}

static ssidwatch_err_t load(const char *body, int *line, ssidpat_err_t *pe) {
    return ssid_watch_load(put(body, strlen(body), 0600), line, pe);
}

static void test_reads_patterns_and_labels(void) {
    int line = -1;
    ssidpat_err_t pe = SSIDPAT_EARG;
    ASSERT_EQ((int)load("# the owner's list\n"
                        "\n"
                        "Heron\tthe van\n"
                        "*Marsh #2*\n"
                        "Lake ?\t\r\n", &line, &pe), (int)SSIDWATCH_OK);
    const ssidpat_list_t *l = ssid_watch_list();
    ASSERT_EQ(l->n, 3);
    ASSERT_EQ(line, 0);
    ASSERT_EQ((int)pe, (int)SSIDPAT_OK);
    ASSERT(strcmp(l->row[0].label, "the van") == 0);
    ASSERT_EQ((int)l->row[0].wild, 0);
    /* '#' after the first column is pattern text, and a space is kept. */
    ASSERT_EQ(ssidpat_find(l, (const uint8_t *)"Old Marsh #24", 13), 1);
    ASSERT(l->row[1].label[0] == '\0');
    /* An empty label after the TAB, and a CR before the newline. */
    ASSERT_EQ(ssidpat_find(l, (const uint8_t *)"Lake 7", 6), 2);
    ASSERT(l->row[2].label[0] == '\0');
    /* No final newline. */
    ASSERT_EQ((int)load("Heron", NULL, NULL), (int)SSIDWATCH_OK);
    ASSERT_EQ(ssid_watch_list()->n, 1);
    unlink(g_path);
}

static void test_a_bad_line_names_its_number_and_empties_the_list(void) {
    int line = 0;
    ssidpat_err_t pe = SSIDPAT_OK;
    ASSERT_EQ((int)load("Heron\n", NULL, NULL), (int)SSIDWATCH_OK);
    ASSERT_EQ(ssid_watch_list()->n, 1);
    ASSERT_EQ((int)load("Heron\n# note\n*?\nMarsh\n", &line, &pe),
              (int)SSIDWATCH_EPATTERN);
    ASSERT_EQ(line, 3);
    ASSERT_EQ((int)pe, (int)SSIDPAT_EFIXED);
    ASSERT_EQ(ssid_watch_list()->n, 0);          /* not the earlier list */
    ASSERT_EQ((int)load("Heron\nHeron\n", &line, &pe), (int)SSIDWATCH_EPATTERN);
    ASSERT_EQ(line, 2);
    ASSERT_EQ((int)pe, (int)SSIDPAT_EDUP);
    ASSERT_EQ((int)load("a1\na2\na3\na4\na5\na6\na7\na8\na9\n", &line, &pe),
              (int)SSIDWATCH_EPATTERN);
    ASSERT_EQ(line, 9);
    ASSERT_EQ((int)pe, (int)SSIDPAT_EFULL);
    unlink(g_path);
}

static void test_line_length(void) {
    char body[SSIDWATCH_LINE_MAX + 8];
    int line = 0;
    ssidpat_err_t pe = SSIDPAT_OK;
    /* The longest line the limits allow: 64 + TAB + 24 + newline. Its
     * pattern is refused as longer than an SSID, which shows the line
     * itself was read whole. */
    memset(body, 'a', SSIDPAT_TEXT_MAX);
    body[SSIDPAT_TEXT_MAX] = '\t';
    memset(body + SSIDPAT_TEXT_MAX + 1, 'b', SSIDPAT_LABEL_MAX);
    body[SSIDWATCH_LINE_MAX - 1] = '\n';
    body[SSIDWATCH_LINE_MAX] = '\0';
    ASSERT_EQ((int)load(body, &line, &pe), (int)SSIDWATCH_EPATTERN);
    ASSERT_EQ((int)pe, (int)SSIDPAT_ENEVER);
    /* One octet more is too long, on the line it is on. */
    memset(body, 'a', SSIDWATCH_LINE_MAX);
    body[SSIDWATCH_LINE_MAX] = '\n';
    body[SSIDWATCH_LINE_MAX + 1] = '\0';
    memmove(body + 3, body, SSIDWATCH_LINE_MAX + 2);
    memcpy(body, "ok\n", 3);
    ASSERT_EQ((int)load(body, &line, &pe), (int)SSIDWATCH_ELONG);
    ASSERT_EQ(line, 2);
    ASSERT_EQ(ssid_watch_list()->n, 0);
    unlink(g_path);
}

static void test_an_embedded_nul_is_refused(void) {
    int line = 0;
    ssidpat_err_t pe = SSIDPAT_OK;
    static const char body[] = "Heron\nMa\0rsh\n";
    ASSERT_EQ((int)ssid_watch_load(put(body, sizeof(body) - 1, 0600), &line, &pe),
              (int)SSIDWATCH_EPATTERN);
    ASSERT_EQ(line, 2);
    ASSERT_EQ((int)pe, (int)SSIDPAT_ETEXT);
    ASSERT_EQ(ssid_watch_list()->n, 0);
    unlink(g_path);
}

/* A list another account can read or write is not the owner's. */
static void test_file_must_be_the_owners_alone(void) {
    static const mode_t open_modes[] = { 0640, 0604, 0660, 0620, 0602, 0610, 0601 };
    int line = -1;
    for (size_t i = 0; i < sizeof(open_modes) / sizeof(open_modes[0]); i++) {
        ASSERT_EQ((int)ssid_watch_load(put("Heron\n", 6, open_modes[i]), &line, NULL),
                  (int)SSIDWATCH_EMODE);
        ASSERT_EQ(line, 0);
        ASSERT_EQ(ssid_watch_list()->n, 0);
    }
    ASSERT_EQ((int)ssid_watch_load(put("Heron\n", 6, 0400), NULL, NULL),
              (int)SSIDWATCH_OK);

    /* A symlink to a good file is refused; so are a directory and a
     * missing file. */
    char link[300];
    snprintf(link, sizeof(link), "%s.lnk", g_path);
    unlink(link);
    ASSERT_EQ(symlink(g_path, link), 0);
    ASSERT_EQ((int)ssid_watch_load(link, NULL, NULL), (int)SSIDWATCH_EOPEN);
    ASSERT_EQ(ssid_watch_list()->n, 0);
    unlink(link);
    unlink(g_path);
    ASSERT_EQ((int)ssid_watch_load(g_path, NULL, NULL), (int)SSIDWATCH_EOPEN);
    ASSERT_EQ((int)ssid_watch_load("/", NULL, NULL), (int)SSIDWATCH_EOPEN);
    ASSERT_EQ((int)ssid_watch_load(NULL, NULL, NULL), (int)SSIDWATCH_EOPEN);
}

/* Every message is a fixed sentence: none can hold a pattern. */
static void test_messages_are_fixed(void) {
    for (int e = SSIDWATCH_OK; e <= SSIDWATCH_EPATTERN; e++)
        for (int p = SSIDPAT_OK; p <= SSIDPAT_EFULL; p++) {
            const char *m = ssid_watch_strerror((ssidwatch_err_t)e, (ssidpat_err_t)p);
            ASSERT(m != NULL && m[0] != '\0');
            ASSERT(strchr(m, '%') == NULL);
        }
}

void run_ssid_watch_tests(void) {
    TEST_SUITE("ssid_watch: the owner's SSID watch list file (#264)");
    RUN_TEST(test_reads_patterns_and_labels);
    RUN_TEST(test_a_bad_line_names_its_number_and_empties_the_list);
    RUN_TEST(test_line_length);
    RUN_TEST(test_an_embedded_nul_is_refused);
    RUN_TEST(test_file_must_be_the_owners_alone);
    RUN_TEST(test_messages_are_fixed);
    ssid_watch_set(NULL);
}
