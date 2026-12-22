/*
 * Setuid-root helper with one job: make the fixed data directory /data
 * writable by z-kt. Render's Docker command skips the image entrypoint, so
 * the witness process is already z-kt and cannot chown a root-owned disk.
 *
 * The path is compiled in. Arguments and the environment are ignored, so
 * this cannot chown an attacker-chosen path or copy an arbitrary seed file.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
    struct passwd *pw;
    struct stat st;

    pw = getpwnam("z-kt");
    if (pw == NULL) return 1;

    if (lstat("/data", &st) != 0) {
        if (errno != ENOENT) return 1;
        if (mkdir("/data", 0755) != 0) return 1;
    } else if (!S_ISDIR(st.st_mode)) {
        return 1;
    }
    if (lchown("/data", pw->pw_uid, pw->pw_gid) != 0) return 1;
    return 0;
}
