// Fixture for engine/ratflea_engine/rules/sast/c.yaml (opengrep --test). Not compiled.
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/ssl.h>
#include <curl/curl.h>

void copy(char *in, SSL_CTX *ctx, CURL *c) {
    char buf[64];
    // ruleid: ratflea.c.unbounded-copy
    strcpy(buf, in);
    // ruleid: ratflea.c.unbounded-copy
    sprintf(buf, "%s", in);
    // ok: ratflea.c.unbounded-copy
    snprintf(buf, sizeof buf, "%s", in);
    // ruleid: ratflea.c.gets
    gets(buf);
    // ruleid: ratflea.c.unbounded-scanf
    scanf("%s", buf);
    // ok: ratflea.c.unbounded-scanf
    scanf("%63s", buf);
    // ruleid: ratflea.c.format-string
    printf(in);
    // ok: ratflea.c.format-string
    printf("%s", in);
    // ruleid: ratflea.c.command-injection
    system(in);
    // ok: ratflea.c.command-injection
    system("reboot");
    // ruleid: ratflea.c.weak-crypto
    MD5_Init(&md);
    // ruleid: ratflea.c.tls-verification-disabled
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    // ok: ratflea.c.tls-verification-disabled
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    // ruleid: ratflea.c.tls-verification-disabled
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0L);
    // ruleid: ratflea.c.insecure-temp-file
    char *t = tmpnam(NULL);
    // ruleid: ratflea.c.weak-random
    srand(time(NULL));
    // ruleid: ratflea.c.world-writable
    chmod("/etc/app.conf", 0777);
}

struct img { int width; int height; char data[10]; };

void heap_bugs(struct img im, char *src) {
    char *a = malloc(16);
    // ruleid: ratflea.c.double-free
    free(a);
    free(a);
}

void heap_ok(void) {
    char *b = malloc(16);
    // ok: ratflea.c.double-free
    free(b);
    b = malloc(32);
    free(b);
}

void uaf(char *src) {
    char *c = malloc(16);
    // ruleid: ratflea.c.use-after-free
    free(c);
    c[0] = 'a';
}

void uaf_ok(void) {
    char *d = malloc(16);
    // ok: ratflea.c.use-after-free
    free(d);
    d = NULL;
    d = malloc(8);
    d[0] = 'a';
}

void sizes(struct img im, size_t n) {
    // ruleid: ratflea.c.allocation-size-overflow
    int s = im.width + im.height;
    char *e = malloc(s);
    // ok: ratflea.c.allocation-size-overflow
    char *f = malloc(n + 1);
    free(e); free(f);
}
