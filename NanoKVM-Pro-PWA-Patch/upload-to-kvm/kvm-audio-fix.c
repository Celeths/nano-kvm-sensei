/*
 * Low-latency ALSA capture shim for NanoKVM Pro (NanoKVM-Server / libkvm.so).
 *
 * Fixes two compounding bugs in NanoKVM Pro's audio capture pipeline:
 *   1. libkvm.so (AudioCapturer::setupHardwareParams) sets period_size=960 (20ms)
 *      without setting buffer_size, so ALSA allocates 65280 frames (1.36s!).
 *   2. NanoKVM-Server (sendAudioStream) reads 1 period per 20ms Go time.Ticker,
 *      so any momentary stall permanently ratchets latency upward (300ms -> 720ms
 *      -> 1360ms XRUN cutout) and can never drain accumulated backlog.
 *
 * What this shim does (ONLY inside NanoKVM-Server, ONLY on /dev/snd/pcmC*D*c):
 *   - Clamps ALSA capture buffer_size to 7680 frames (160ms) instead of 65280 (1.36s).
 *   - Boosts the audio capture thread to real-time SCHED_RR priority 20 (fallback nice -15)
 *     so background CPU tasks cannot preempt capture for 200ms.
 *   - Before each 960-frame read, checks SNDRV_PCM_IOCTL_DELAY: if > 2880 frames (>60ms)
 *     are queued, discards stale 960-frame chunks until <= 1920 frames remain so the
 *     caller's read returns fresh audio with ~20ms steady-state ALSA delay.
 *
 * Build on NanoKVM Pro (ARM64 Linux):
 *   gcc -O2 -Wall -Wextra -shared -fPIC -o libkvm_audio_fix.so kvm-audio-fix.c -ldl
 *
 * Load safely via systemd drop-in (/etc/systemd/system/nanokvm.service.d/kvm-audio-fix.conf):
 *   [Service]
 *   Environment=LD_PRELOAD=/root/kvm/libkvm_audio_fix.so
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <sched.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
#include <sound/asound.h>

typedef int (*ioctl_fn_t)(int, unsigned long, ...);

static ioctl_fn_t real_ioctl_fn = NULL;
static int is_target_process = 0;
static atomic_int cached_capture_fd = -1;
static __thread int thread_prio_boosted = 0;
static __thread uint8_t discard_buf[960 * 8]; /* up to 8 bytes/frame (32-bit stereo) */

static unsigned int cfg_max_buf_frames = 7680;       /* 8 x 960 = 160ms */
static long cfg_drain_high_frames = 2880;            /* > 60ms triggers catch-up */
static long cfg_drain_target_frames = 1920;          /* leave <= 40ms before 20ms read -> <= 20ms after */
static int cfg_rt_prio = 20;

static unsigned int read_env_uint(const char *name, unsigned int fallback) {
    const char *v = getenv(name);
    if (!v || !*v) return fallback;
    char *end = NULL;
    unsigned long val = strtoul(v, &end, 10);
    if (end == v || *end != '\0') return fallback;
    return (unsigned int)val;
}

__attribute__((constructor))
static void kvm_audio_fix_init(void) {
    real_ioctl_fn = (ioctl_fn_t)dlsym(RTLD_NEXT, "ioctl");

    char comm[64];
    FILE *f = fopen("/proc/self/comm", "r");
    if (f) {
        if (fgets(comm, sizeof(comm), f)) {
            if (strncmp(comm, "NanoKVM-Server", 14) == 0) {
                is_target_process = 1;
            }
        }
        fclose(f);
    }

    if (!is_target_process) return;

    cfg_max_buf_frames = read_env_uint("KVM_AUDIO_MAX_BUF_FRAMES", cfg_max_buf_frames);
    cfg_drain_high_frames = (long)read_env_uint("KVM_AUDIO_DRAIN_HIGH_FRAMES", (unsigned int)cfg_drain_high_frames);
    cfg_drain_target_frames = (long)read_env_uint("KVM_AUDIO_DRAIN_TARGET_FRAMES", (unsigned int)cfg_drain_target_frames);
    cfg_rt_prio = (int)read_env_uint("KVM_AUDIO_RT_PRIO", (unsigned int)cfg_rt_prio);

    if (cfg_drain_target_frames < 1440) cfg_drain_target_frames = 1440;
    if (cfg_drain_high_frames > 0 && cfg_drain_high_frames <= cfg_drain_target_frames) {
        cfg_drain_high_frames = cfg_drain_target_frames + 960;
    }

    fprintf(stderr,
            "[kvm-audio-fix] loaded (max_buf=%u frames, drain >%ld -> <=%ld frames, rt_prio=%d)\n",
            cfg_max_buf_frames, cfg_drain_high_frames, cfg_drain_target_frames, cfg_rt_prio);
}

static inline ioctl_fn_t get_real_ioctl(void) {
    if (__builtin_expect(!real_ioctl_fn, 0)) {
        real_ioctl_fn = (ioctl_fn_t)dlsym(RTLD_NEXT, "ioctl");
    }
    return real_ioctl_fn;
}

static int check_capture_pcm_fd(int fd) {
    if (fd < 0) return 0;
    char proc_path[64];
    char target[256];
    snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(proc_path, target, sizeof(target) - 1);
    if (n <= 13) return 0;
    target[n] = '\0';
    /* Match ALSA capture PCM devices (/dev/snd/pcmC<card>D<dev>c), never playback (...p) */
    return (strncmp(target, "/dev/snd/pcmC", 13) == 0 && target[n - 1] == 'c');
}

static int is_capture_pcm_fd(int fd, int force_verify) {
    if (!force_verify && fd >= 0 && fd == atomic_load_explicit(&cached_capture_fd, memory_order_relaxed)) {
        return 1;
    }
    if (check_capture_pcm_fd(fd)) {
        atomic_store_explicit(&cached_capture_fd, fd, memory_order_relaxed);
        return 1;
    }
    return 0;
}

static void boost_audio_thread_priority(void) {
    if (thread_prio_boosted) return;
    thread_prio_boosted = 1;

    if (cfg_rt_prio > 0) {
        struct sched_param sp;
        memset(&sp, 0, sizeof(sp));
        sp.sched_priority = cfg_rt_prio;
        if (sched_setscheduler(0, SCHED_RR, &sp) == 0) {
            fprintf(stderr, "[kvm-audio-fix] boosted capture thread to SCHED_RR prio %d\n", cfg_rt_prio);
            return;
        }
    }
    if (setpriority(PRIO_PROCESS, 0, -15) == 0) {
        fprintf(stderr, "[kvm-audio-fix] boosted capture thread nice to -15\n");
    }
}

static inline struct snd_interval *hw_interval(struct snd_pcm_hw_params *p, int param) {
    return &p->intervals[param - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL];
}

int ioctl(int fd, unsigned long request, ...) {
    ioctl_fn_t real_ioctl = get_real_ioctl();
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);

    if (__builtin_expect(!is_target_process, 1)) {
        return real_ioctl(fd, request, arg);
    }

    if (request == SNDRV_PCM_IOCTL_HW_REFINE || request == SNDRV_PCM_IOCTL_HW_PARAMS) {
        if (arg && cfg_max_buf_frames >= 1920 && is_capture_pcm_fd(fd, 1)) {
            struct snd_pcm_hw_params *p = (struct snd_pcm_hw_params *)arg;
            struct snd_pcm_hw_params orig = *p;
            struct snd_interval *bs = hw_interval(p, SNDRV_PCM_HW_PARAM_BUFFER_SIZE);

            if (bs->min <= cfg_max_buf_frames && bs->max > cfg_max_buf_frames) {
                bs->max = cfg_max_buf_frames;
                bs->openmax = 0;
                p->rmask |= (1U << SNDRV_PCM_HW_PARAM_BUFFER_SIZE);
            }

            int rc = real_ioctl(fd, request, p);
            if (rc < 0) {
                /* Safe fallback: never break ALSA hardware negotiation */
                *p = orig;
                rc = real_ioctl(fd, request, p);
            } else if (request == SNDRV_PCM_IOCTL_HW_PARAMS) {
                struct snd_interval *final_bs = hw_interval(p, SNDRV_PCM_HW_PARAM_BUFFER_SIZE);
                struct snd_interval *final_ps = hw_interval(p, SNDRV_PCM_HW_PARAM_PERIOD_SIZE);
                fprintf(stderr,
                        "[kvm-audio-fix] capture PCM configured: buffer_size=%u period_size=%u\n",
                        final_bs->min, final_ps->min);
            }
            return rc;
        }
    } else if (request == SNDRV_PCM_IOCTL_READI_FRAMES) {
        if (arg && is_capture_pcm_fd(fd, 0)) {
            boost_audio_thread_priority();

            struct snd_xferi *xf = (struct snd_xferi *)arg;
            if (xf->frames == 960 && cfg_drain_high_frames > 0) {
                snd_pcm_sframes_t delay = 0;
                if (real_ioctl(fd, SNDRV_PCM_IOCTL_DELAY, &delay) == 0 && delay > cfg_drain_high_frames) {
                    long start_delay = (long)delay;
                    int dropped = 0;
                    while (delay > cfg_drain_target_frames && dropped < 16) {
                        struct snd_xferi tmp;
                        tmp.result = 0;
                        tmp.buf = discard_buf;
                        tmp.frames = 960;
                        if (real_ioctl(fd, SNDRV_PCM_IOCTL_READI_FRAMES, &tmp) != 0 || tmp.result <= 0) {
                            break;
                        }
                        dropped++;
                        delay -= tmp.result;
                    }
                    if (dropped > 0) {
                        static time_t last_log = 0;
                        time_t now = time(NULL);
                        if (now - last_log >= 5) {
                            last_log = now;
                            fprintf(stderr,
                                    "[kvm-audio-fix] drained %d stale periods (delay %ld -> %ld frames)\n",
                                    dropped, start_delay, (long)delay);
                        }
                    }
                }
            }
        }
    }

    return real_ioctl(fd, request, arg);
}
