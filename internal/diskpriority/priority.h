#ifndef GATE_DISK_PRIORITY_H
#define GATE_DISK_PRIORITY_H

/* Returns 0, or the error number of the system. */
int gate_lower_disk_priority(void);

/* Returns 1 after gate_lower_disk_priority on this thread. */
int gate_has_low_disk_priority(void);

#endif
