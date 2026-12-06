/* SPDX-License-Identifier: AGPL-3.0-only */
/* STATUS: DIAMANT VGT SUPREME
 *
 * Independent bpffs pin-name probe (Track B 6.4.0, task 32 verification).
 *
 * Live-host root cause under test: Linux bpffs rejects file names containing a
 * '.' with EPERM (bpf_obj_pin -> -EPERM), so the previous updater/self-defense
 * temporary pin names (".NAME.tmp", "xdp-eth0.tmp.<pid>") could never be pinned.
 * This probe proves the kernel contract directly, without the GeDefense code:
 *
 *   1. a pinned object whose file name contains '.' fails (record errno/EPERM),
 *   2. the same object pinned under a dot-free name succeeds,
 *   3. a dot-free temporary pin can be renamed over an existing dot-free pin
 *      (atomic pin replacement contract used by the fix).
 *
 * It must be run as root with a mounted bpffs; otherwise it reports SKIP/exit 77
 * so CI without privileges never claims a PASS. No repository state is touched;
 * every pin lives under the provided bpffs directory and is removed again.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>


static long bpf_syscall(enum bpf_cmd command, union bpf_attr *attributes)
{
    return syscall(__NR_bpf, command, attributes, sizeof(*attributes));
}

static int create_array_map(int *fd)
{
    union bpf_attr attributes;
    memset(&attributes, 0, sizeof(attributes));
    attributes.map_type = BPF_MAP_TYPE_ARRAY;
    attributes.key_size = 4;
    attributes.value_size = 4;
    attributes.max_entries = 1;
    long result = bpf_syscall(BPF_MAP_CREATE, &attributes);
    if (result < 0) {
        return -errno;
    }
    *fd = (int)result;
    return 0;
}

static int pin_object(int fd, const char *path)
{
    union bpf_attr attributes;
    memset(&attributes, 0, sizeof(attributes));
    attributes.pathname = (uint64_t)(uintptr_t)path;
    attributes.bpf_fd = (uint32_t)fd;
    if (bpf_syscall(BPF_OBJ_PIN, &attributes) < 0) {
        return -errno;
    }
    return 0;
}

static void report(const char *label, int result)
{
    if (result == 0) {
        printf("RESULT %-28s rc=0\n", label);
    } else {
        printf("RESULT %-28s rc=%d errno=%d (%s)\n", label, result, -result, strerror(-result));
    }
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s <mounted-bpffs-directory>\n", argv[0]);
        return 2;
    }
    const char *pin_root = argv[1];
    if (pin_root[0] != '/') {
        fprintf(stderr, "bpffs directory must be absolute: %s\n", pin_root);
        return 2;
    }

    char directory[512];
    snprintf(directory, sizeof(directory), "%s/vgt_probe_dir_%ld", pin_root, (long)getpid());
    int directory_rc = mkdir(directory, 0700);
    report("mkdir-on-bpffs", directory_rc == 0 ? 0 : -errno);
    if (directory_rc == 0) {
        (void)rmdir(directory);
    }

    int map_fd = -1;
    int map_rc = create_array_map(&map_fd);
    report("bpf-map-create", map_rc);
    if (map_rc != 0) {
        if (map_rc == -EPERM || map_rc == -EACCES) {
            fprintf(stderr,
                    "PROBE BLOCKED: BPF_MAP_CREATE errno=%d (%s); missing CAP_BPF/CAP_SYS_ADMIN in this environment\n",
                    -map_rc, strerror(-map_rc));
            return 77;
        }
        return 2;
    }

    char dotted[512], temporary[512], canonical[512], legacy_regular[512];
    snprintf(dotted, sizeof(dotted), "%s/vgt_probe_%ld.mid_dot", pin_root, (long)getpid());
    snprintf(temporary, sizeof(temporary), "%s/vgt_probe_%ld__tmp", pin_root, (long)getpid());
    snprintf(canonical, sizeof(canonical), "%s/vgt_probe_%ld_final", pin_root, (long)getpid());
    snprintf(legacy_regular, sizeof(legacy_regular), "%s/vgt_probe_%ld..regular", pin_root, (long)getpid());

    int dotted_rc = pin_object(map_fd, dotted);
    report("pin-dotted-name", dotted_rc);
    int temporary_rc = pin_object(map_fd, temporary);
    report("pin-dotfree-temp", temporary_rc);

    int second_fd = -1;
    int second_rc = create_array_map(&second_fd);
    report("bpf-map-create-second", second_rc);
    int canonical_rc = 0;
    int rename_rc = 0;
    if (second_rc == 0) {
        canonical_rc = pin_object(second_fd, canonical);
        report("pin-dotfree-canonical", canonical_rc);
    }
    if (temporary_rc == 0 && canonical_rc == 0) {
        rename_rc = rename(temporary, canonical);
        int saved_errno = errno;
        if (rename_rc == 0) {
            struct stat temporary_stat, canonical_stat;
            int temporary_missing = lstat(temporary, &temporary_stat) == -1 && errno == ENOENT;
            int canonical_ok = lstat(canonical, &canonical_stat) == 0 && S_ISREG(canonical_stat.st_mode);
            printf("RESULT %-28s rc=0 temp_removed=%d canonical_regular=%d\n",
                   "rename-over-existing-pin", temporary_missing, canonical_ok);
            report("rename-gc", temporary_missing && canonical_ok ? 0 : -EINVAL);
        } else {
            printf("RESULT %-28s rc=%d errno=%d (%s)\n", "rename-over-existing-pin", -1,
                   saved_errno, strerror(saved_errno));
            rename_rc = -saved_errno;
        }
    }

    int regular_rc = open(legacy_regular, O_CREAT | O_EXCL | O_RDONLY, 0600) < 0 ? -errno : 0;
    report("regular-file-create-on-bpffs", regular_rc);

    /* MapData::from_pin equivalent: BPF_OBJ_GET opens an independent fd. Verify on
     * the real kernel that the fd stays usable after the pin file disappears and
     * can be re-pinned (self-healing contract). */
    int obj_get_rc = -1, unlink_live_rc = -1, update_after_unlink_rc = -1, repin_after_unlink_rc = -1;
    if (canonical_rc == 0) {
        union bpf_attr get_attributes;
        memset(&get_attributes, 0, sizeof(get_attributes));
        get_attributes.pathname = (uint64_t)(uintptr_t)canonical;
        long reopened = bpf_syscall(BPF_OBJ_GET, &get_attributes);
        obj_get_rc = reopened < 0 ? -errno : 0;
        report("obj-get-pinned-map", obj_get_rc);
        if (reopened >= 0) {
            unlink_live_rc = unlink(canonical) == 0 ? 0 : -errno;
            report("unlink-pin-file", unlink_live_rc);
            uint32_t key = 0, value = 1234;
            union bpf_attr update_attributes;
            memset(&update_attributes, 0, sizeof(update_attributes));
            update_attributes.map_fd = (uint32_t)reopened;
            update_attributes.key = (uint64_t)(uintptr_t)&key;
            update_attributes.value = (uint64_t)(uintptr_t)&value;
            update_attributes.flags = 0;
            update_after_unlink_rc = bpf_syscall(BPF_MAP_UPDATE_ELEM, &update_attributes) < 0 ? -errno : 0;
            report("map-update-after-unlink", update_after_unlink_rc);
            char repinned[512];
            snprintf(repinned, sizeof(repinned), "%s/vgt_probe_%ld_reopened", pin_root, (long)getpid());
            union bpf_attr pin_attributes;
            memset(&pin_attributes, 0, sizeof(pin_attributes));
            pin_attributes.pathname = (uint64_t)(uintptr_t)repinned;
            pin_attributes.bpf_fd = (uint32_t)reopened;
            repin_after_unlink_rc = bpf_syscall(BPF_OBJ_PIN, &pin_attributes) < 0 ? -errno : 0;
            report("repin-fd-after-unlink", repin_after_unlink_rc);
            (void)unlink(repinned);
            close((int)reopened);
        }
    }

    (void)unlink(canonical);
    (void)unlink(temporary);
    (void)unlink(dotted);
    (void)unlink(legacy_regular);
    if (map_fd >= 0) {
        close(map_fd);
    }
    if (second_fd >= 0) {
        close(second_fd);
    }

    int failures = 0;
    if (dotted_rc != -EPERM) {
        printf("UNEXPECTED dotted-name pin: want EPERM, got rc=%d\n", dotted_rc);
        failures++;
    }
    if (temporary_rc != 0) {
        printf("UNEXPECTED dotfree temp pin: rc=%d\n", temporary_rc);
        failures++;
    }
    if (canonical_rc != 0) {
        printf("UNEXPECTED dotfree canonical pin: rc=%d\n", canonical_rc);
        failures++;
    }
    if (rename_rc != 0) {
        printf("UNEXPECTED rename-over-pin: rc=%d\n", rename_rc);
        failures++;
    }
    if (obj_get_rc != 0) {
        printf("UNEXPECTED BPF_OBJ_GET: rc=%d\n", obj_get_rc);
        failures++;
    }
    if (unlink_live_rc != 0) {
        printf("UNEXPECTED unlink of live pin: rc=%d\n", unlink_live_rc);
        failures++;
    }
    if (update_after_unlink_rc != 0) {
        printf("UNEXPECTED map update after pin unlink: rc=%d\n", update_after_unlink_rc);
        failures++;
    }
    if (repin_after_unlink_rc != 0) {
        printf("UNEXPECTED re-pin of fd after unlink: rc=%d\n", repin_after_unlink_rc);
        failures++;
    }
    if (failures != 0) {
        printf("BPFFS PROBE FAIL: %d unexpected result(s)\n", failures);
        return 2;
    }
    printf("BPFFS PROBE PASS: dotted pin EPERM, dot-free pin OK, rename-over dot-free pin OK\n");
    return 0;
}
