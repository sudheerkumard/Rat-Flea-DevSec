#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>

struct n { struct n *next; int v; };

void copy_len(char *dst, const char *src) {
    int n = atoi(src);
    // ruleid: ratflea.c.input-controls-copy-size
    memcpy(dst, src, n);
}

void copy_checked(char *dst, const char *src) {
    int n = atoi(src);
    // ok: ratflea.c.input-controls-copy-size
    memcpy(dst, src, MIN(n, 16));
}

int table[8];
int lookup(const char *s) {
    int i = atoi(s);
    // ruleid: ratflea.c.input-controls-array-index
    return table[i];
}

void alloc_from_input(const char *s) {
    int n = atoi(s);
    // ruleid: ratflea.c.input-controls-allocation-size
    char *p = malloc(n);
    free(p);
}

void run(int argc, char **argv) {
    char cmd[64];
    strcpy(cmd, argv[1]);
    // ruleid: ratflea.c.input-reaches-command
    system(argv[1]);
}

void run_fixed(void) {
    // ok: ratflea.c.input-reaches-command
    system("ls -l");
}

void log_line(void) {
    char line[128];
    // ruleid: ratflea.c.read-buffer-used-as-format
    fgets(line, sizeof line, stdin);
    printf(line);
}

void log_line_ok(void) {
    char line[128];
    fgets(line, sizeof line, stdin);
    // ok: ratflea.c.read-buffer-used-as-format
    printf("%s", line);
}

void run_line(void) {
    char cmd[128];
    // ruleid: ratflea.c.read-buffer-run-as-command
    fgets(cmd, sizeof cmd, stdin);
    system(cmd);
}

void fmt_arg(char **argv) {
    // ruleid: ratflea.c.input-reaches-format-string
    printf(argv[1]);
}

void free_loop(struct n *p) {
    // ruleid: ratflea.c.use-after-free-in-loop
    while (p) {
        free(p);
        p = p->next;
    }
}

void free_loop_ok(struct n *p) {
    // ok: ratflea.c.use-after-free-in-loop
    while (p) {
        struct n *nx = p->next;
        free(p);
        p = nx;
    }
}

// ruleid: ratflea.c.return-of-stack-address
char *bad_name(void) {
    char buf[32];
    snprintf(buf, sizeof buf, "x");
    return buf;
}

void signed_len(char *d, char *s, int len) {
    // ruleid: ratflea.c.signed-length-compared
    int l = len;
    if (l > 100) { return; }
    memcpy(d, s, l);
}
