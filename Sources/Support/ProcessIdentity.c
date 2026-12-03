#include "ProcessIdentity.h"
#include <libproc.h>
#include <string.h>

static int info(pid_t pid, struct proc_bsdinfo *value) {
    memset(value, 0, sizeof(*value));
    return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, value, sizeof(*value)) == sizeof(*value);
}
pid_t cg_parent_pid(pid_t pid) {
    struct proc_bsdinfo value;
    return info(pid, &value) ? (pid_t)value.pbi_ppid : -1;
}
uint64_t cg_process_birth(pid_t pid) {
    struct proc_bsdinfo value;
    return info(pid, &value) ? value.pbi_start_tvsec * 1000000ULL + value.pbi_start_tvusec : 0;
}
