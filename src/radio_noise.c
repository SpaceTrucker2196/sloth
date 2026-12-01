/* Per-radio noise floor; see radio_noise.h. */
#include "radio_noise.h"

#include <math.h>
#include <pthread.h>
#include <string.h>

#include "df.h"
#include "mon_radios.h"

/* The tables cover every radio either registry can number. */
typedef char radio_noise_covers_mon[RADIO_NOISE_MAX >= MON_RADIO_MAX ? 1 : -1];
typedef char radio_noise_covers_df[RADIO_NOISE_MAX >= DF_MAX_RADIOS ? 1 : -1];

typedef struct {
    int      n;          /* frames in the mean, at most RADIO_NOISE_WEIGHT; 0 none */
    double   mean;
    uint64_t last_ms;
} level_t;

static level_t         g_lv[2][RADIO_NOISE_MAX];
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

static level_t *slot(radio_noise_kind_t kind, int radio) {
    if (kind != RADIO_NOISE_SENSOR && kind != RADIO_NOISE_DF) return NULL;
    if (radio < 0 || radio >= RADIO_NOISE_MAX) return NULL;
    return &g_lv[kind][radio];
}

/* A stamp ahead of now (another thread's, taken first) is age 0. */
static int stale(const level_t *l, uint64_t now_ms) {
    return now_ms > l->last_ms && now_ms - l->last_ms > RADIO_NOISE_STALE_MS;
}

void radio_noise_reset(void) {
    pthread_mutex_lock(&g_mu);
    memset(g_lv, 0, sizeof(g_lv));
    pthread_mutex_unlock(&g_mu);
}

void radio_noise_frame(radio_noise_kind_t kind, int radio,
                       const radiotap_info_t *rt, uint64_t now_ms) {
    level_t *l = slot(kind, radio);
    if (!l || !rt || !rt->has_noise || rt->bad_fcs) return;
    if (rt->noise_dbm >= 0 || rt->noise_dbm == -128) return;
    pthread_mutex_lock(&g_mu);
    if (l->n && stale(l, now_ms)) l->n = 0;
    if (l->n == 0) l->mean = 0;
    if (l->n < RADIO_NOISE_WEIGHT) l->n++;
    l->mean += (rt->noise_dbm - l->mean) / l->n;
    if (now_ms > l->last_ms || l->n == 1) l->last_ms = now_ms;
    pthread_mutex_unlock(&g_mu);
}

int radio_noise_get(radio_noise_kind_t kind, int radio, uint64_t now_ms, int *out) {
    const level_t *l = slot(kind, radio);
    if (!l || !out) return 0;
    pthread_mutex_lock(&g_mu);
    int ok = l->n > 0 && !stale(l, now_ms);
    if (ok) *out = (int)floor(l->mean + 0.5);
    pthread_mutex_unlock(&g_mu);
    return ok;
}

int radio_noise_df(int i, uint64_t now_ms, int *out) {
    return i == 0 ? radio_noise_get(RADIO_NOISE_SENSOR, 0, now_ms, out)
                  : radio_noise_get(RADIO_NOISE_DF, i, now_ms, out);
}
