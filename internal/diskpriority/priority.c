#include "priority.h"

#include <errno.h>

#ifdef __APPLE__

#include <sys/resource.h>

int gate_lower_disk_priority(void) {
	if (setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, IOPOL_UTILITY) != 0) {
		return errno;
	}

	return 0;
}

int gate_has_low_disk_priority(void) {
	return getiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD) == IOPOL_UTILITY;
}

#else

#include <sys/syscall.h>
#include <unistd.h>

/* Thread 0 is the current thread. The value is the lowest best-effort level. */
enum { who_process = 1, current_thread = 0, lowest_best_effort = 2 << 13 | 7 };

int gate_lower_disk_priority(void) {
	if (syscall(SYS_ioprio_set, who_process, current_thread, lowest_best_effort) != 0) {
		return errno;
	}

	return 0;
}

int gate_has_low_disk_priority(void) {
	return syscall(SYS_ioprio_get, who_process, current_thread) == lowest_best_effort;
}

#endif
