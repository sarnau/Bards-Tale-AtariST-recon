/* Just enough to build the Alcyon host tools with Apple clang. */
#ifndef HOSTCOMPAT_H
#define HOSTCOMPAT_H
#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <stdarg.h>
/* after the system headers, so their own declarations keep their names */
#define getmode alc_getmode
#ifndef __intptr_t
#define __intptr_t intptr_t
#endif
typedef void (*sighandler_t)(int);
#define lmalloc(size) malloc(size)
#define lrealloc(ptr, size) realloc(ptr, size)
#define lcalloc(n, size) calloc(n, size)
#ifndef _va_alist
#define _va_alist , ...
#define _va_dcl
#endif
#endif
