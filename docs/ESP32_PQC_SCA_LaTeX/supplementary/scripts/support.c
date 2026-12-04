/* Minimal runtime for emulating the audited code on RV32 under Unicorn.
 * memcpy/memset/memmove/memcmp are written as plain byte loops whose control
 * flow depends only on the length, so they cannot introduce data-dependent
 * behaviour of their own.  randombytes() reads from a pool that the Python
 * harness fills before each call, which makes every run reproducible. */
#include <stddef.h>
#include <stdint.h>

uint8_t audit_pool[8192];
uint32_t audit_pool_idx;

void *memcpy(void *d, const void *s, size_t n) {
  uint8_t *dd = d; const uint8_t *ss = s;
  for (size_t i = 0; i < n; i++) dd[i] = ss[i];
  return d;
}
void *memmove(void *d, const void *s, size_t n) {
  uint8_t *dd = d; const uint8_t *ss = s;
  if (dd < ss) { for (size_t i = 0; i < n; i++) dd[i] = ss[i]; }
  else { for (size_t i = n; i > 0; i--) dd[i-1] = ss[i-1]; }
  return d;
}
void *memset(void *d, int c, size_t n) {
  uint8_t *dd = d;
  for (size_t i = 0; i < n; i++) dd[i] = (uint8_t)c;
  return d;
}
int memcmp(const void *a, const void *b, size_t n) {
  const uint8_t *x = a, *y = b; int r = 0;
  for (size_t i = 0; i < n; i++) r |= x[i] ^ y[i];
  return r;
}
int randombytes(uint8_t *out, size_t outlen) {
  for (size_t i = 0; i < outlen; i++) {
    out[i] = audit_pool[audit_pool_idx % sizeof(audit_pool)];
    audit_pool_idx++;
  }
  return 0;
}
void abort(void) { for (;;) {} }
