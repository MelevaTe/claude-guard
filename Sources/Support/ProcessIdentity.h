#include <stdint.h>
#include <sys/types.h>

pid_t cg_parent_pid(pid_t pid);
uint64_t cg_process_birth(pid_t pid);
