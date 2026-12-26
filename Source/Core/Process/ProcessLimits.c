#include "Core/Process/ProcessLimits.h"

#include "Kernel/Config.h"

#define STACK_DEFAULT      (8ull * 1024ull * 1024ull)
#define SIGNALS_DEFAULT    4096ull
#define MSGQUEUE_DEFAULT   819200ull

process_limit_t process_limit_default(uint32_t resource)
{
    switch (resource) {
        case PROCESS_LIMIT_STACK:
            return (process_limit_t){ STACK_DEFAULT, PROCESS_LIMIT_NONE };
        case PROCESS_LIMIT_CORE:
            return (process_limit_t){ 0u, PROCESS_LIMIT_NONE };
        case PROCESS_LIMIT_NPROC:
            return (process_limit_t){ OS_CONFIG_PROCESS_MAX_COUNT, OS_CONFIG_PROCESS_MAX_COUNT };
        case PROCESS_LIMIT_NOFILE:
            return (process_limit_t){ OS_CONFIG_FILE_MAX_FD, OS_CONFIG_FILE_MAX_FD };
        case PROCESS_LIMIT_SIGPENDING:
            return (process_limit_t){ SIGNALS_DEFAULT, SIGNALS_DEFAULT };
        case PROCESS_LIMIT_MSGQUEUE:
            return (process_limit_t){ MSGQUEUE_DEFAULT, MSGQUEUE_DEFAULT };
        case PROCESS_LIMIT_NICE:
        case PROCESS_LIMIT_RTPRIO:
            return (process_limit_t){ 0u, 0u };
        default:
            return (process_limit_t){ PROCESS_LIMIT_NONE, PROCESS_LIMIT_NONE };
    }
}
