#ifdef PLATFORM_LINUX

#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#include "platform/linux_nvml.h"

/* nvml.h, by hand: what each query takes and gives. */
typedef int nvml_ret_t;                        /* nvmlReturn_t; 0 NVML_SUCCESS */
typedef struct nvml_dev *nvml_dev_t;           /* nvmlDevice_t, opaque */
typedef struct { unsigned int gpu, memory; } nvml_util_t;            /* percent */
typedef struct { unsigned long long total, free, used; } nvml_mem_t; /* bytes */
#define NVML_TEMPERATURE_GPU   0
#define NVML_NAME_BUF          96              /* NVML_DEVICE_NAME_V2_BUFFER_SIZE */

static struct {
    void *lib;
    nvml_ret_t  (*init)(void);
    nvml_ret_t  (*shutdown)(void);
    const char *(*errstr)(nvml_ret_t);
    nvml_ret_t  (*count)(unsigned int *);
    nvml_ret_t  (*handle)(unsigned int, nvml_dev_t *);
    nvml_ret_t  (*name)(nvml_dev_t, char *, unsigned int);
    nvml_ret_t  (*util)(nvml_dev_t, nvml_util_t *);
    nvml_ret_t  (*mem)(nvml_dev_t, nvml_mem_t *);
    nvml_ret_t  (*temp)(nvml_dev_t, int, unsigned int *);
    nvml_ret_t  (*power)(nvml_dev_t, unsigned int *);   /* milliwatts */
    nvml_ret_t  (*limit)(nvml_dev_t, unsigned int *);   /* milliwatts */
} N;

static int nv_count(void) {
    unsigned int n = 0;
    if (!N.lib || N.count(&n) != 0) return -1;
    return n > 64 ? 64 : (int)n;
}

static int nv_read(int i, sys_gpu_t *out) {
    nvml_dev_t d = NULL;
    if (!N.lib || i < 0 || N.handle((unsigned int)i, &d) != 0 || !d) return -1;
    char nm[NVML_NAME_BUF];
    nm[0] = '\0';
    if (N.name(d, nm, (unsigned int)sizeof(nm)) == 0) {
        /* Cut to the record's field; sys_gpu_bound() cleans it. */
        size_t n = strnlen(nm, sizeof(nm));
        if (n >= sizeof(out->name)) n = sizeof(out->name) - 1;
        memcpy(out->name, nm, n);
        out->name[n] = '\0';
    }
    nvml_util_t u;
    if (N.util(d, &u) == 0) {
        out->has_util = 1;
        out->util_pct = u.gpu > 1000u ? 1000 : (int)u.gpu;
        out->mem_util_pct = u.memory > 1000u ? 1000 : (int)u.memory;
    }
    nvml_mem_t m;
    if (N.mem(d, &m) == 0) {
        out->has_mem = 1;
        out->mem_total_mb = (long long)(m.total >> 20);
        out->mem_used_mb = (long long)(m.used >> 20);
    }
    unsigned int v;
    if (N.temp(d, NVML_TEMPERATURE_GPU, &v) == 0) {
        out->has_temp = 1;
        out->temp_c = v > 1000u ? 1000 : (int)v;
    }
    if (N.power(d, &v) == 0) { out->has_power = 1; out->power_w = v / 1000.0; }
    if (N.limit(d, &v) == 0) { out->has_limit = 1; out->power_limit_w = v / 1000.0; }
    return 0;
}

static const sys_gpu_reader_t READER = { nv_count, nv_read };

void linux_nvml_close(void) {
    if (!N.lib) return;
    if (N.shutdown) N.shutdown();
    dlclose(N.lib);
    memset(&N, 0, sizeof(N));
}

/* dlsym() returns void *; ISO C has no conversion to a function
 * pointer, so the address is copied (POSIX's own advice for dlsym). */
static int sym(const char *name, void *fp, char *err, size_t errsz) {
    void *p = dlsym(N.lib, name);
    if (!p) { snprintf(err, errsz, "%s not in the library", name); return -1; }
    memcpy(fp, &p, sizeof(p));
    return 0;
}

const sys_gpu_reader_t *linux_nvml_open(const char *lib, char *err, size_t errsz) {
    if (N.lib) return &READER;
    N.lib = dlopen(lib ? lib : "libnvidia-ml.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!N.lib) {
        const char *e = dlerror();
        snprintf(err, errsz, "%s", e ? e : "the library did not load");
        return NULL;
    }
    if (sym("nvmlInit_v2", &N.init, err, errsz) ||
        sym("nvmlShutdown", &N.shutdown, err, errsz) ||
        sym("nvmlErrorString", &N.errstr, err, errsz) ||
        sym("nvmlDeviceGetCount_v2", &N.count, err, errsz) ||
        sym("nvmlDeviceGetHandleByIndex_v2", &N.handle, err, errsz) ||
        sym("nvmlDeviceGetName", &N.name, err, errsz) ||
        sym("nvmlDeviceGetUtilizationRates", &N.util, err, errsz) ||
        sym("nvmlDeviceGetMemoryInfo", &N.mem, err, errsz) ||
        sym("nvmlDeviceGetTemperature", &N.temp, err, errsz) ||
        sym("nvmlDeviceGetPowerUsage", &N.power, err, errsz) ||
        sym("nvmlDeviceGetEnforcedPowerLimit", &N.limit, err, errsz)) {
        dlclose(N.lib);
        memset(&N, 0, sizeof(N));
        return NULL;
    }
    nvml_ret_t r = N.init();
    if (r != 0) {
        const char *e = N.errstr(r);
        snprintf(err, errsz, "nvmlInit_v2: %s", e ? e : "refused");
        dlclose(N.lib);
        memset(&N, 0, sizeof(N));
        return NULL;
    }
    return &READER;
}

#else
/* Off Linux: an empty translation unit (Makefile, LINUX_PLATFORM_SRCS). */
typedef int linux_nvml_empty_t;
#endif
