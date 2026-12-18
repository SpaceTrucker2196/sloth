#include <pthread.h>
#include <stdio.h>
#include <string.h>

#include "name_res_feed.h"
#include "name_res.h"

static pthread_mutex_t  g_mu = PTHREAD_MUTEX_INITIALIZER;
static name_res_table_t g_table;
static int              g_init = 0;

static void ensure_init_locked(void) {
    if (!g_init) {
        name_res_init(&g_table);
        g_init = 1;
    }
}

void name_res_feed(const char *responder, const char *raw_name,
                    name_res_proto_t proto, time_t now) {
    if (!responder || !responder[0] || !raw_name || !raw_name[0]) return;
    if (strchr(responder, ':') != NULL) return;   /* IPv4 only (name_res.h) */

    char folded[NAME_RES_NAME_MAX];
    if (name_res_fold(raw_name, folded, sizeof(folded)) == 0) return;

    pthread_mutex_lock(&g_mu);
    ensure_init_locked();
    name_res_record(&g_table, responder, folded, proto, now,
                     NAME_RES_FEED_WINDOW_S);
    pthread_mutex_unlock(&g_mu);
}

int name_res_feed_count(const char *responder, time_t now) {
    pthread_mutex_lock(&g_mu);
    ensure_init_locked();
    int n = name_res_distinct_count(&g_table, responder, now,
                                     NAME_RES_FEED_WINDOW_S);
    pthread_mutex_unlock(&g_mu);
    return n;
}

int name_res_feed_count_non_mdns(const char *responder, time_t now) {
    pthread_mutex_lock(&g_mu);
    ensure_init_locked();
    int n = name_res_distinct_count_non_mdns(&g_table, responder, now,
                                              NAME_RES_FEED_WINDOW_S);
    pthread_mutex_unlock(&g_mu);
    return n;
}

int name_res_feed_responders(char out[][NAME_RES_ADDR_MAX], int max) {
    if (!out || max <= 0) return 0;
    pthread_mutex_lock(&g_mu);
    ensure_init_locked();
    int n = g_table.n;
    if (n > max) n = max;
    for (int i = 0; i < n; i++)
        snprintf(out[i], NAME_RES_ADDR_MAX, "%s", g_table.rows[i].addr);
    pthread_mutex_unlock(&g_mu);
    return n;
}

void name_res_feed_clear(void) {
    pthread_mutex_lock(&g_mu);
    name_res_init(&g_table);
    g_init = 1;
    pthread_mutex_unlock(&g_mu);
}
