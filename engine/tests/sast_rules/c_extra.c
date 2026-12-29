#include <stdlib.h>
#include <string.h>
#include <alloca.h>

struct node { int v; };

void copies(char *dst, const char *src, size_t dlen) {
    // ruleid: ratflea.c.copy-size-from-source
    strncpy(dst, src, strlen(src));
    // ruleid: ratflea.c.copy-size-from-source
    memcpy(dst, src, strlen(src));
    // ok: ratflea.c.copy-size-from-source
    strncpy(dst, src, dlen - 1);
}

void alloc(void) {
    struct node *n;
    // ruleid: ratflea.c.allocation-not-checked
    n = malloc(sizeof(struct node));
    n->v = 1;

    struct node *m;
    m = malloc(sizeof(struct node));
    if (m == NULL) { return; }
    // ok: ratflea.c.allocation-not-checked
    m->v = 2;
}

void stack(size_t len) {
    // ruleid: ratflea.c.stack-allocation-from-variable
    char *buf = alloca(len);
    // ok: ratflea.c.stack-allocation-from-variable
    char *fixed = alloca(64);
}
