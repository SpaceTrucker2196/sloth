/* The GPU reader behind --gpu (owner ruling 2026-12-13, "NVML, opt-in
 * flag"; src/sys_status.h, "The GPU").
 *
 * libnvidia-ml.so.1 is loaded at run time with dlopen(), so the build
 * needs no NVIDIA header or library and a host without the driver runs
 * the same binary. Only read-only queries are looked up: nvmlInit_v2,
 * nvmlShutdown, nvmlErrorString, nvmlDeviceGetCount_v2,
 * nvmlDeviceGetHandleByIndex_v2, nvmlDeviceGetName,
 * nvmlDeviceGetUtilizationRates, nvmlDeviceGetMemoryInfo,
 * nvmlDeviceGetTemperature, nvmlDeviceGetPowerUsage and
 * nvmlDeviceGetEnforcedPowerLimit. No setter is named, so none can be
 * called. Their signatures and structs are NVIDIA's NVML API
 * Reference (nvml.h, "Device Queries"), written out here by hand.
 *
 * A failure (no library, a symbol missing, nvmlInit_v2 refused) leaves
 * no reader: the daemon says why on stderr and runs on without the GPU
 * figures. */
#ifndef SLOTH_LINUX_NVML_H
#define SLOTH_LINUX_NVML_H

#include <stddef.h>
#include "sys_status.h"

/* The reader, or NULL with why in err. lib: the library to load, NULL
 * for libnvidia-ml.so.1 (a test passes its own stand-in). */
const sys_gpu_reader_t *linux_nvml_open(const char *lib, char *err, size_t errsz);
/* nvmlShutdown() and dlclose(); the reader is gone after. */
void linux_nvml_close(void);

#endif
