/* Directory walks which happen inside libc: it neither lists nor opens
 * directories through the functions a program could be made to import. */
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <ftw.h>
#include <glob.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <fts.h>
#endif

static int files, directories;
static long long bytes;

static int visit(const char *path, const struct stat *status, int type,
                 struct FTW *position)
{
    (void)path;
    (void)position;
    if (type == FTW_F) {
        files++;
        bytes += status->st_size;
    } else {
        directories++;
    }
    return 0;
}

static int visible(const struct dirent *entry)
{
    return entry->d_name[0] != '.';
}

static void report(const char *name, int result)
{
    printf("%s %d: %d files %d directories %lld bytes\n", name, result,
           files, directories, bytes);
    files = directories = 0;
    bytes = 0;
}

static void print_glob(const char *root, const char *pattern)
{
    char path[PATH_MAX];
    glob_t found;
    int result;

    snprintf(path, sizeof(path), "%s/%s", root, pattern);
    result = glob(path, GLOB_MARK, NULL, &found);
    printf("glob %s %d:", pattern, result);
    if (result == 0) {
        for (size_t i = 0; i < found.gl_pathc; i++)
            printf(" %s", found.gl_pathv[i] + strlen(root));
        globfree(&found);
    }
    puts("");
}

/* One file has many names. */
static void print_spellings(const char *root)
{
    static const char *const names[] = {
        "", "/", "//", "/.", "/deeper/", "/deeper/..", "/./deeper",
        "/deeper/../b.txt", "//deeper//c.txt", "/b.txt/", "/none/../b.txt",
        "/deeper/../../sub/b.txt",
    };
    int directory = open(root, O_RDONLY | O_DIRECTORY);

    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        char path[PATH_MAX], real[PATH_MAX];
        struct stat status;
        DIR *stream;
        int absolute, relative;

        snprintf(path, sizeof(path), "%s%s", root, names[i]);
        absolute = open(path, O_RDONLY);
        relative = names[i][0] && names[i][1] && names[i][1] != '/'
            ? openat(directory, names[i] + 1, O_RDONLY) : -1;
        stream = opendir(path);
        printf("%s: open %d openat %d opendir %d stat %d access %d %s\n",
               names[i], absolute >= 0, relative >= 0, stream != NULL,
               stat(path, &status) == 0 ? (int)(status.st_mode & S_IFMT) : -1,
               access(path, R_OK),
               realpath(path, real) ? real + strlen(root) : "none");
        if (stream)
            closedir(stream);
        if (absolute >= 0)
            close(absolute);
        if (relative >= 0)
            close(relative);
    }
    close(directory);
}

int main(int argc, char **argv)
{
    struct dirent **names;
    DIR *stream;
    int count;

    if (argc != 2)
        return 2;
    count = scandir(argv[1], &names, visible, alphasort);
    printf("scandir %d:", count);
    for (int i = 0; i < count; i++)
        printf(" %s", names[i]->d_name);
    puts("");
    print_glob(argv[1], "*");
    print_glob(argv[1], "*/*.txt");
    print_glob(argv[1], "s?b/absent*");
    {
        char path[PATH_MAX];

        snprintf(path, sizeof(path), "%s/sub", argv[1]);
        print_spellings(path);
    }
    report("nftw", nftw(argv[1], visit, 8, 0));
    report("nftw one descriptor", nftw(argv[1], visit, 1, FTW_PHYS));

#ifdef __GLIBC__
    {
        char *roots[] = { argv[1], NULL };
        FTS *tree = fts_open(roots, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
        FTSENT *entry;
        int descriptor;

        while (tree && (entry = fts_read(tree))) {
            files += entry->fts_info == FTS_F;
            directories += entry->fts_info == FTS_D;
        }
        report("fts", tree ? fts_close(tree) : -1);
        printf("scandirat %d", scandirat(AT_FDCWD, argv[1], &names, visible,
                                         alphasort));
        descriptor = open(argv[1], O_RDONLY | O_DIRECTORY);
        printf(" %d\n", scandirat(descriptor, "sub", &names, visible,
                                  alphasort));
        close(descriptor);
    }
#endif

    /* Reading a stream to its end twice gives the same entries. */
    stream = opendir(argv[1]);
    if (!stream)
        return 3;
    for (int pass = 0; pass < 2; pass++) {
        struct dirent *entry;

        count = 0;
        while ((entry = readdir(stream)))
            count += visible(entry);
        rewinddir(stream);
        printf("pass %d ", count);
    }
    puts("");
    return closedir(stream);
}
