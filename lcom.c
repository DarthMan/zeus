/**
 * Warning! fcntl64() redirects to fcntl().
 * If you really need fcntl64() with x64
 * values, you might need changes in this
 * file (strictly fcntl-related).
 */

#ifdef __linux__

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <sys/types.h>
#include <sys/stat.h>

#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <time.h>
#include <math.h>
#include <pthread.h>
#include <dlfcn.h>

// GLIBC >= 2.33 omits legacy *xstat* prototypes from <sys/stat.h>, though libc still exports them.
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 33))
int __xstat(int ver, const char* path, struct stat* stat_buf);
int __fxstat(int ver, int fildes, struct stat* stat_buf);
int __lxstat(int ver, const char* path, struct stat* stat_buf);
int __fxstat64(int ver, int fildes, void* stat_buf);
int __lxstat64(int ver, const char* path, void* stat_buf);
#endif

/////////////////////////// stat() /////////////////////////////////////////////////////

__asm__(".symver stat, __xstat@GLIBC_2.0");

int __wrap_stat(const char* _0, struct stat* _1)
{
#ifndef __x86_64__
    return __xstat(3, _0, _1);
#else
    return __xstat(1, _0, _1);
#endif
}

/////////////////////////// dlopen() /////////////////////////////////////////////////////

__asm__(".symver dlopen, dlopen@GLIBC_2.1");

void* __wrap_dlopen(const char* _0, int _1)
{
    return dlopen(_0, _1);
}

/////////////////////////// dlsym() /////////////////////////////////////////////////////

__asm__(".symver dlsym, dlsym@GLIBC_2.0");

void* __wrap_dlsym(void* _0, const char* _1)
{
    return dlsym(_0, _1);
}

/////////////////////////// dlclose() /////////////////////////////////////////////////////

__asm__(".symver dlclose, dlclose@GLIBC_2.0");

int __wrap_dlclose(void* _0)
{
    return dlclose(_0);
}

/////////////////////////// dladdr() /////////////////////////////////////////////////////

__asm__(".symver dladdr, dladdr@GLIBC_2.0");

int __wrap_dladdr(const void* _0, void* _1)
{
    return dladdr(_0, _1);
}

/////////////////////////// strtoull() /////////////////////////////////////////////////////

__asm__(".symver __isoc23_strtoull, strtoull@GLIBC_2.0");

unsigned long long int __wrap___isoc23_strtoull(const char* _0, char** _1, int _2)
{
    return strtoull(_0, _1, _2);
}

/////////////////////////// strtol() /////////////////////////////////////////////////////

__asm__(".symver __isoc23_strtol, strtol@GLIBC_2.0");

long __wrap___isoc23_strtol(const char* _0, char** _1, int _2)
{
    return strtol(_0, _1, _2);
}

/////////////////////////// vsscanf() /////////////////////////////////////////////////////

__asm__(".symver __isoc99_vsscanf, vsscanf@GLIBC_2.0");

int __wrap___isoc99_vsscanf(const char* _0, const char* _1, va_list _2)
{
    return vsscanf(_0, _1, _2);
}

__asm__(".symver __isoc23_vsscanf, vsscanf@GLIBC_2.0");

int __wrap___isoc23_vsscanf(const char* _0, const char* _1, va_list _2)
{
    return vsscanf(_0, _1, _2);
}

/////////////////////////// sscanf() /////////////////////////////////////////////////////

int __wrap___isoc23_sscanf(const char* _0, const char* _1, ...)
{
    va_list _2;
    va_start(_2, _1);
    int _3 = vsscanf(_0, _1, _2);
    va_end(_2);
    return _3;
}

/////////////////////////// fstat() /////////////////////////////////////////////////////

__asm__(".symver fstat, __fxstat@GLIBC_2.0");

int __wrap_fstat(int _0, struct stat* _1)
{
#ifndef __x86_64__
    return __fxstat(3, _0, _1);
#else
    return __fxstat(1, _0, _1);
#endif
}

/////////////////////////// lstat() /////////////////////////////////////////////////////

__asm__(".symver lstat, __lxstat@GLIBC_2.0");

int __wrap_lstat(const char* _0, struct stat* _1)
{
#ifndef __x86_64__
    return __lxstat(3, _0, _1);
#else
    return __lxstat(1, _0, _1);
#endif
}

/////////////////////////// fstat64() /////////////////////////////////////////////////////

__asm__(".symver fstat64, __fxstat64@GLIBC_2.2");

int __wrap_fstat64(int _0, void* _1)
{
#ifndef __x86_64__
    return __fxstat64(3, _0, _1);
#else
    return __fxstat64(1, _0, _1);
#endif
}

/////////////////////////// lstat64() /////////////////////////////////////////////////////

__asm__(".symver lstat64, __lxstat64@GLIBC_2.2");

int __wrap_lstat64(const char* _0, void* _1)
{
#ifndef __x86_64__
    return __lxstat64(3, _0, _1);
#else
    return __lxstat64(1, _0, _1);
#endif
}

/////////////////////////// pow() /////////////////////////////////////////////////////

__asm__(".symver pow, pow@GLIBC_2.0");

double __wrap_pow(double _0, double _1)
{
    return pow(_0, _1);
}

/////////////////////////// dlerror() /////////////////////////////////////////////////////

__asm__(".symver dlerror, dlerror@GLIBC_2.0");

char* __wrap_dlerror()
{
    return dlerror();
}

/////////////////////////// fcntl() /////////////////////////////////////////////////////

__asm__(".symver fcntl, fcntl@GLIBC_2.0");

/**
F_GETFD,
F_GETFL,
F_GETOWN,
F_GETSIG,
F_GETLEASE,
F_GET_SEALS,
F_GETPIPE_SZ,
F_DUPFD,
F_SETFD,
F_SETFL,
F_SETOWN,
F_SETSIG,
F_SETLEASE,
F_NOTIFY,
F_SETPIPE_SZ,
F_ADD_SEALS,
F_SETLK,
F_SETLKW,
F_GETLK,
F_OFD_SETLK,
F_OFD_SETLKW,
F_OFD_GETLK,
F_GETOWN_EX,
F_SETOWN_EX,
F_GET_RW_HINT,
F_SET_RW_HINT,
F_GET_FILE_RW_HINT,
F_SET_FILE_RW_HINT,
---------------------------------------------
1
3
9
11
1025
1034
1032
0
2
4
8
10
1024
1026
1031
1033
6
7
5
37
38
36
16
15
1035
1036
1037
1038
*/

int __wrap_fcntl(int _0, int _1, ...)
{
    va_list _2;
    va_start(_2, _1);
    int _4;
    switch (_1)
    {
        case 1:
        case 3:
        case 9:
        case 11:
        case 1025:
        case 1034:
        case 1032:
        {
            _4 = fcntl(_0, _1);
            break;
        }
        case 0:
        case 2:
        case 4:
        case 8:
        case 10:
        case 1024:
        case 1026:
        case 1031:
        case 1033:
        {
            _4 = fcntl(_0, _1, va_arg(_2, int));
            break;
        }
        case 6:
        case 7:
        case 5:
        case 37:
        case 38:
        case 36:
        {
            _4 = fcntl(_0, _1, va_arg(_2, struct flock*));
            break;
        }
        case 16:
        case 15:
        {
            _4 = fcntl(_0, _1, va_arg(_2, struct f_owner_ex*));
            break;
        }
        case 1035:
        case 1036:
        case 1037:
        case 1038:
        {
            _4 = fcntl(_0, _1, va_arg(_2, unsigned long long*));
            break;
        }
        default:
        {
            _4 = fcntl(_0, _1);
            break;
        }
    }
    va_end(_2);
    return _4;
}

/////////////////////////// fcntl64() /////////////////////////////////////////////////////

__asm__(".symver fcntl64, fcntl@GLIBC_2.0");

int __wrap_fcntl64(int _0, int _1, ...)
{
    va_list _2;
    va_start(_2, _1);
    int _4;
    switch (_1)
    {
        case 1:
        case 3:
        case 9:
        case 11:
        case 1025:
        case 1034:
        case 1032:
        {
            _4 = fcntl(_0, _1);
            break;
        }
        case 0:
        case 2:
        case 4:
        case 8:
        case 10:
        case 1024:
        case 1026:
        case 1031:
        case 1033:
        {
            _4 = fcntl(_0, _1, va_arg(_2, int));
            break;
        }
        case 6:
        case 7:
        case 5:
        case 37:
        case 38:
        case 36:
        {
            _4 = fcntl(_0, _1, va_arg(_2, struct flock*));
            break;
        }
        case 16:
        case 15:
        {
            _4 = fcntl(_0, _1, va_arg(_2, struct f_owner_ex*));
            break;
        }
        case 1035:
        case 1036:
        case 1037:
        case 1038:
        {
            _4 = fcntl(_0, _1, va_arg(_2, unsigned long long*));
            break;
        }
        default:
        {
            _4 = fcntl(_0, _1);
            break;
        }
    }
    va_end(_2);
    return _4;
}

/////////////////////////// clock_gettime() /////////////////////////////////////////////////////

__asm__(".symver clock_gettime, clock_gettime@GLIBC_2.2");

int __wrap_clock_gettime(clockid_t _0, struct timespec* _1)
{
    return clock_gettime(_0, _1);
}

/////////////////////////// log() /////////////////////////////////////////////////////

__asm__(".symver log, log@GLIBC_2.0");

double __wrap_log(double _0)
{
    return log(_0);
}

/////////////////////////// pthread_mutex_trylock() /////////////////////////////////////////////////////

__asm__(".symver pthread_mutex_trylock, pthread_mutex_trylock@GLIBC_2.0");

int __wrap_pthread_mutex_trylock(pthread_mutex_t* _0)
{
    return pthread_mutex_trylock(_0);
}

/////////////////////////// pthread_create() /////////////////////////////////////////////////////

__asm__(".symver pthread_create, pthread_create@GLIBC_2.1");

int __wrap_pthread_create(pthread_t* _0, const pthread_attr_t* _1, void* (*_2) (void*), void* _3)
{
    return pthread_create(_0, _1, _2, _3);
}

/////////////////////////// pthread_mutexattr_init() /////////////////////////////////////////////////////

__asm__(".symver pthread_mutexattr_init, pthread_mutexattr_init@GLIBC_2.0");

int __wrap_pthread_mutexattr_init(pthread_mutexattr_t* _0)
{
    return pthread_mutexattr_init(_0);
}

/////////////////////////// pthread_key_create() /////////////////////////////////////////////////////

__asm__(".symver pthread_key_create, pthread_key_create@GLIBC_2.0");

int __wrap_pthread_key_create(pthread_key_t* _0, void (*_1) (void*))
{
    return pthread_key_create(_0, _1);
}

/////////////////////////// pthread_key_delete() /////////////////////////////////////////////////////

__asm__(".symver pthread_key_delete, pthread_key_delete@GLIBC_2.0");

int __wrap_pthread_key_delete(pthread_key_t _0)
{
    return pthread_key_delete(_0);
}

/////////////////////////// pthread_join() /////////////////////////////////////////////////////

__asm__(".symver pthread_join, pthread_join@GLIBC_2.0");

int __wrap_pthread_join(pthread_t _0, void** _1)
{
    return pthread_join(_0, _1);
}

/////////////////////////// pthread_cond_destroy() /////////////////////////////////////////////////////

__asm__(".symver pthread_cond_destroy, pthread_cond_destroy@GLIBC_2.3.2");

int __wrap_pthread_cond_destroy(pthread_cond_t* _0)
{
    return pthread_cond_destroy(_0);
}

/////////////////////////// pthread_mutexattr_destroy() /////////////////////////////////////////////////////

__asm__(".symver pthread_mutexattr_destroy, pthread_mutexattr_destroy@GLIBC_2.0");

int __wrap_pthread_mutexattr_destroy(pthread_mutexattr_t* _0)
{
    return pthread_mutexattr_destroy(_0);
}

/////////////////////////// pthread_setspecific() /////////////////////////////////////////////////////

__asm__(".symver pthread_setspecific, pthread_setspecific@GLIBC_2.0");

int __wrap_pthread_setspecific(pthread_key_t _0, const void* _1)
{
    return pthread_setspecific(_0, _1);
}

/////////////////////////// pthread_cond_signal() /////////////////////////////////////////////////////

__asm__(".symver pthread_cond_signal, pthread_cond_signal@GLIBC_2.3.2");

int __wrap_pthread_cond_signal(pthread_cond_t* _0)
{
    return pthread_cond_signal(_0);
}

/////////////////////////// pthread_cond_timedwait() /////////////////////////////////////////////////////

__asm__(".symver pthread_cond_timedwait, pthread_cond_timedwait@GLIBC_2.3.2");

int __wrap_pthread_cond_timedwait(pthread_cond_t* _0, pthread_mutex_t* _1, const struct timespec* _2)
{
    return pthread_cond_timedwait(_0, _1, _2);
}

/////////////////////////// pthread_once() /////////////////////////////////////////////////////

__asm__(".symver pthread_once, pthread_once@GLIBC_2.0");

int __wrap_pthread_once(pthread_once_t* _0, void (*_1) (void))
{
    return pthread_once(_0, _1);
}

/////////////////////////// pthread_cond_init() /////////////////////////////////////////////////////

__asm__(".symver pthread_cond_init, pthread_cond_init@GLIBC_2.3.2");

int __wrap_pthread_cond_init(pthread_cond_t* _0, const pthread_condattr_t* _1)
{
    return pthread_cond_init(_0, _1);
}

/////////////////////////// pthread_getspecific() /////////////////////////////////////////////////////

__asm__(".symver pthread_getspecific, pthread_getspecific@GLIBC_2.0");

void* __wrap_pthread_getspecific(pthread_key_t _0)
{
    return pthread_getspecific(_0);
}

/////////////////////////// pthread_cond_wait() /////////////////////////////////////////////////////

__asm__(".symver pthread_cond_wait, pthread_cond_wait@GLIBC_2.3.2");

int __wrap_pthread_cond_wait(pthread_cond_t* _0, pthread_mutex_t* _1)
{
    return pthread_cond_wait(_0, _1);
}

/////////////////////////// pthread_mutexattr_settype() /////////////////////////////////////////////////////

__asm__(".symver pthread_mutexattr_settype, pthread_mutexattr_settype@GLIBC_2.1");

int __wrap_pthread_mutexattr_settype(pthread_mutexattr_t* _0, int _1)
{
    return pthread_mutexattr_settype(_0, _1);
}

/////////////////////////// pthread_cond_broadcast() /////////////////////////////////////////////////////

__asm__(".symver pthread_cond_broadcast, pthread_cond_broadcast@GLIBC_2.3.2");

int __wrap_pthread_cond_broadcast(pthread_cond_t* _0)
{
    return pthread_cond_broadcast(_0);
}

#endif