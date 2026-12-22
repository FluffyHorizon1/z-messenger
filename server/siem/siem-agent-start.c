/*
 * Setuid helper for the SCS SIEM agent.
 *
 * The container's service user (z-kt or node) is not root, so it cannot
 * su-exec or setpriv into another account. This binary is setuid and setgid
 * scs-siem, not root: the only thing it can become is the agent user. It
 * then execs the fixed agent runner. Arguments are ignored. A caller-supplied
 * path cannot be executed.
 *
 * The parent returns immediately after fork, still as the service user, so
 * the entrypoint can exec the relay or witness unchanged. The child is in
 * its own session, so that later exec does not deliver SIGHUP to the agent.
 */
#define _GNU_SOURCE

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <unistd.h>
#include <pwd.h>

static void scrub_linker_env(void) {
    unsetenv("LD_PRELOAD");
    unsetenv("LD_LIBRARY_PATH");
    unsetenv("LD_AUDIT");
    unsetenv("LD_DEBUG");
    unsetenv("LD_DEBUG_OUTPUT");
    unsetenv("LD_ORIGIN_PATH");
    unsetenv("IFS");
    unsetenv("ENV");
    unsetenv("BASH_ENV");
    unsetenv("SHELLOPTS");
    unsetenv("PS4");
    unsetenv("GLOBIGNORE");
}

int main(void) {
    struct passwd *pw;
    pid_t pid;
    int devnull;

    pid = fork();
    if (pid < 0) return 1;
    if (pid > 0) return 0;

    if (setsid() < 0) return 1;
    pw = getpwnam("scs-siem");
    if (pw == NULL) return 1;
    /* egid/euid are already scs-siem because the file is setgid and setuid.
       Lock real and saved ids to the same so the caller cannot switch back. */
    if (setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) != 0) {
        fprintf(stderr, "[scs-siem] could not set the agent group\n");
        return 1;
    }
    if (setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid) != 0) {
        fprintf(stderr, "[scs-siem] could not set the agent user\n");
        return 1;
    }
    if (getuid() != pw->pw_uid || geteuid() != pw->pw_uid) return 1;
    if (getgid() != pw->pw_gid || getegid() != pw->pw_gid) return 1;
    /* Best effort. A seccomp profile may refuse prctl; the uid change is
       what keeps the service user from reading the key. */
    (void) prctl(PR_SET_DUMPABLE, 0);

    devnull = open("/dev/null", O_RDONLY);
    if (devnull >= 0) {
        if (dup2(devnull, STDIN_FILENO) < 0) return 1;
        if (devnull != STDIN_FILENO) close(devnull);
    }
    if (chdir("/") != 0) return 1;
    scrub_linker_env();
    if (setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1) != 0) {
        return 1;
    }
    execl("/bin/sh", "sh", "/usr/local/bin/siem-agent-run", (char *)NULL);
    fprintf(stderr, "[scs-siem] could not exec the agent runner\n");
    return 1;
}
