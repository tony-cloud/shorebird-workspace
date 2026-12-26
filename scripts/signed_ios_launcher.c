// The publisher supplies the installation pins in a generated header before signing.
#define _DARWIN_C_SOURCE
#include <CommonCrypto/CommonDigest.h>
#include <Security/Security.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__arm64__) || !defined(__APPLE__)
#error The signed iOS launcher requires native Apple arm64
#endif

#define SYSTEM_PATH "PATH=/usr/bin:/bin:/usr/sbin:/sbin"
#define STATE "/flutter/bin/cache/shorebird/state"

static char mount_path[PATH_MAX], root[PATH_MAX];
static dev_t image;

static _Noreturn void fail(const char *reason, const char *path) {
    fprintf(stderr, "signed iOS launcher: %s: %s\n", reason, path);
    exit(EXIT_FAILURE);
}

static void member(char *path, const char *suffix) {
    if (strlcpy(path, root, PATH_MAX) >= PATH_MAX || strlcat(path, suffix, PATH_MAX) >= PATH_MAX)
        fail("path too long", suffix);
}

static void check_signature(void) {
    SecCodeRef self = NULL;
    SecStaticCodeRef code = NULL;
    SecRequirementRef requirement = NULL;
    CFDictionaryRef info = NULL;
    int flags = 0;
    if (SecCodeCopySelf(kSecCSDefaultFlags, &self) ||
        SecRequirementCreateWithString(CFSTR(REQUIREMENT), kSecCSDefaultFlags, &requirement) ||
        SecCodeCheckValidity(self, kSecCSDefaultFlags, requirement) ||
        SecCodeCopyStaticCode(self, kSecCSDefaultFlags, &code) ||
        SecStaticCodeCheckValidity(code, kSecCSStrictValidate, requirement) ||
        SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info))
        fail("invalid Developer ID signature", mount_path);
    CFNumberRef value = CFDictionaryGetValue(info, kSecCodeInfoFlags);
    if (!value || !CFNumberGetValue(value, kCFNumberIntType, &flags) || !(flags & kSecCodeSignatureRuntime))
        fail("hardened runtime required", mount_path);
    CFRelease(info);
    CFRelease(code);
    CFRelease(requirement);
    CFRelease(self);
}

static void check_mount(void) {
    struct statfs fs, *mounts = NULL;
    if (statfs(mount_path, &fs) || strcmp(fs.f_mntonname, mount_path) || strcmp(fs.f_fstypename, "apfs") ||
        (fs.f_flags & (MNT_RDONLY | MNT_LOCAL | MNT_IGNORE_OWNERSHIP | MNT_NOEXEC)) != (MNT_RDONLY | MNT_LOCAL))
        fail("expected read-only local APFS mount", mount_path);
    int count = getmntinfo_r_np(&mounts, MNT_NOWAIT);
    if (count <= 0) fail("cannot inspect mounts", mount_path);
    size_t length = strlen(mount_path);
    for (int i = 0; i < count; ++i) {
        const char *name = mounts[i].f_mntonname;
        if (!strncmp(name, mount_path, length) && name[length] == '/')
            fail("unexpected nested mount", name);
    }
    free(mounts);
}

// The complete inventory check admits exactly the files and directories below root.
// Match the kernel's spelling too, including case on a case-insensitive image.
static int checked_open(const char *path, int regular) {
    char physical[PATH_MAX];
    struct stat st;
    int fd = open(path, O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0 || fstat(fd, &st) || st.st_dev != image ||
        fcntl(fd, F_GETPATH, physical) || strcmp(path, physical) ||
        (S_ISREG(st.st_mode) ? st.st_nlink != 1 : regular || !S_ISDIR(st.st_mode)))
        fail("invalid protected path", path);
    return fd;
}

static void check_member(const char *suffix, const char *expected) {
    char path[PATH_MAX], hex[CC_SHA256_DIGEST_LENGTH * 2 + 1];
    unsigned char buffer[65536], digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_CTX ctx;
    member(path, suffix);
    int fd = checked_open(path, 1);
    CC_SHA256_Init(&ctx);
    ssize_t size;
    while ((size = read(fd, buffer, sizeof buffer)) > 0)
        CC_SHA256_Update(&ctx, buffer, (CC_LONG)size);
    if (size || close(fd)) fail("cannot read protected file", path);
    CC_SHA256_Final(digest, &ctx);
    for (size_t i = 0; i < sizeof digest; ++i) snprintf(hex + i * 2, 3, "%02x", digest[i]);
    if (strcmp(hex, expected)) fail("digest mismatch", path);
}

static void verify_tree(void) {
    char verifier[PATH_MAX];
    member(verifier, "/bin/internal/shorebird_sdk_members.pl");
    check_member("/.shorebird-install/members.tsv", MEMBERS_SHA256);
    check_member("/.shorebird-install/signed-ios.json", DEPLOYMENT_SHA256);
    check_member("/.shorebird-install/local-scope.json", SCOPE_SHA256);
    check_member("/flutter/bin/internal/members/" SDK_SHA256 ".tsv", SDK_SHA256);
    check_member("/flutter/bin/internal/artifact-catalog.v4.json", CATALOG_SHA256);
    check_member("/bin/internal/shorebird_sdk_members.pl", VERIFIER_SHA256);
    char *args[] = {"/usr/bin/perl", verifier, root, "--signed-ios", MEMBERS_SHA256, NULL};
    char *env[] = {SYSTEM_PATH, "LC_ALL=C", NULL};
    pid_t pid;
    int status;
    if (posix_spawn(&pid, args[0], NULL, NULL, args, env)) fail("cannot start verifier", verifier);
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) fail("cannot wait for verifier", verifier);
    if (!WIFEXITED(status) || WEXITSTATUS(status)) fail("installation verification failed", root);
    check_mount();
}

static void check_request(const char *path) {
    size_t length = strlen(root);
    if (strncmp(root, path, length) || (path[length] && path[length] != '/'))
        fail("invalid protected path", path);
    // Only the link itself belongs to the verified tree. Never follow it for a path request.
    if (!strcmp(path + length, STATE)) {
        struct stat st;
        if (lstat(path, &st) || !S_ISLNK(st.st_mode) || st.st_dev != image)
            fail("invalid protected path", path);
    } else {
        close(checked_open(path, 0));
    }
}

static _Noreturn void dispatch(int argc, char **argv) {
    // Keep the explicit publisher inputs, but never inherit shell functions, interpreter
    // startup files, compiler options or a caller-selected executable search path.
    int flutter = argc > 1 && !strcmp(argv[1], "--flutter");
    int dart = argc > 1 && !strcmp(argv[1], "--dart");
    const char *const keys[] = {
        "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL", "TERM", "CI", "PUB_CACHE",
        "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "AUTH_SERVICE_URL",
        "SHOREBIRD_HOSTED_URL", "SHOREBIRD_PUBLICATION_CA_FILE", "SHOREBIRD_RELEASE_TRUST",
        "SHOREBIRD_TOKEN", "SHOREBIRD_BUILD_MANIFEST_SIGNER", "SHOREBIRD_BUILD_MANIFEST_SIGNER_KEY_ID",
        "SHOREBIRD_PATCH_ARTIFACT_SIGNER", "SHOREBIRD_PATCH_ARTIFACT_SIGNER_KEY_ID",
        "SHOREBIRD_UPDATE_ROLE_POLICY", "SHOREBIRD_APPLE_TEAM_IDS", "SHOREBIRD_AOT_PATCH_KEY_ID",
        "SHOREBIRD_AOT_PATCH_KEY_HEX", "SHOREBIRD_SELECTION_V3_CONFIG",
        "SHOREBIRD_SECURITY_PROFILE", "SHOREBIRD_TOOLCHAIN_ID", "SHOREBIRD_DIVERSIFICATION_PROFILE_ID",
        "SHOREBIRD_RELEASE_ROOT", "SHOREBIRD_RELEASE_MIN_DELEGATIONS_VERSION", "SHOREBIRD_DART_SDK_SHA256",
        "SHOREBIRD_ORIGIN_MODE", "SHOREBIRD_ARTIFACT_BASE_URL", "SHOREBIRD_DOWNLOAD_URL",
        "SHOREBIRD_FLUTTER_STORAGE_BASE_URL", "FLUTTER_STORAGE_BASE_URL",
        flutter || dart ? NULL : "SHOREBIRD_UPDATE_AUTHORITY_ISSUER",
    };
    char *env[sizeof keys / sizeof *keys + 3] = {
        SYSTEM_PATH ":/opt/homebrew/bin:/usr/local/bin", "SHOREBIRD_ARTIFACT_OFFLINE=1",
    };
    size_t n = 2;
    for (size_t i = 0; i < sizeof keys / sizeof *keys; ++i) {
        if (!keys[i]) continue;
        const char *value = getenv(keys[i]);
        if (value && (!strncmp(value, "() {", 4) || asprintf(&env[n++], "%s=%s", keys[i], value) < 0))
            fail("invalid environment", keys[i]);
    }
    char script[PATH_MAX];
    member(script, flutter ? "/flutter/bin/flutter" : dart ? "/flutter/bin/dart" : "/bin/shorebird");
    close(checked_open(script, 1));
    char **args = calloc((size_t)argc + 2, sizeof *args);
    if (!args) fail("cannot allocate arguments", script);
    args[0] = "/bin/bash";
    args[1] = script;
    for (int i = flutter || dart ? 2 : 1, j = 2; i < argc; ++i) args[j++] = argv[i];
    execve(args[0], args, env);
    fail("cannot start verified entry point", script);
}

int main(int argc, char **argv) {
    char self[PROC_PIDPATHINFO_MAXSIZE];
    struct stat st;
    if (!getuid() || getuid() != BUILD_UID || geteuid() != getuid())
        fail("wrong build account", TOOLCHAIN);
    if (!argc || proc_pidpath(getpid(), self, sizeof self) <= 0 || strcmp(self, argv[0]) ||
        strlen(self) >= PATH_MAX || strcmp(strrchr(self, '/'), "/shorebird"))
        fail("invalid launcher path", TOOLCHAIN);
    strlcpy(mount_path, self, sizeof mount_path);
    *strrchr(mount_path, '/') = '\0';
    check_mount();
    // Hold the mount for the duration of admission and across the verifier subprocess.
    int anchor = open(mount_path, O_DIRECTORY | O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC);
    if (anchor < 0 || fstat(anchor, &st)) fail("cannot open image", mount_path);
    image = st.st_dev;
    close(checked_open(self, 1));
    check_signature();
    int length = snprintf(root, sizeof root, "%s/%s/darwin-arm64", mount_path, &TOOLCHAIN[7]);
    if (length < 0 || length >= (int)sizeof root) fail("invalid installation root", mount_path);
    int verify = argc > 1 && !strcmp(argv[1], "--verify-install");
    if (verify && (argc < 3 || strcmp(argv[2], root))) fail("invalid installation root", root);
    verify_tree();
    if (verify) {
        for (int i = 3; i < argc; ++i) check_request(argv[i]);
        return EXIT_SUCCESS;
    }
    dispatch(argc, argv);
}
