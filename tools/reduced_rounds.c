/*
 * Reduced-round falsification harness for the two primitive assumptions the
 * analysis rests on: HChaCha20's key direction (A2') and keyed BLAKE3's
 * compression function (A3, L3.3).
 *
 * This is an experiment, not a proof. It answers one question: at the round
 * counts the construction actually uses, does a small number of statistical
 * tests see any structure that a random function would not have -- and does
 * the same harness *do* see the structure at reduced rounds (the positive
 * control that makes a negative result meaningful)?
 *
 * Implemented here rather than in the Python tools because it needs ~10^8
 * primitive evaluations; pthreads over all cores, no external dependencies.
 * `tools/reduced_rounds.py` compiles this file, runs it, parses the JSON
 * lines, and cross-checks full-round outputs against an independent pure
 * Python implementation.
 *
 * Modes:
 *   avalanche  -- one-bit input difference; count output bits that never /
 *                 always flip, and output words whose difference is always 0
 *   diff       -- same sampling, but reports per-word zero-difference counts
 *   collisions -- truncated-output birthday count (29 bits per worker
 *                 partition, 32 bits in aggregate)
 *   preimage   -- mean trials to hit a k-bit zero prefix
 *   kat        -- full-round outputs as hex, for the Python reference check
 *
 * CLI: reduced_rounds <alg> <mode> [--threads N] [--trials N] [--samples N]
 *      [--bits K] [--count N]
 * alg: hchacha | b3
 */
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_THREADS 64
#define MAX_WORDS 8

static const uint32_t CHACHA_CONST[4] = {0x61707865u, 0x3320646eu, 0x79622d32u,
                                         0x6b206574u};
/* BLAKE3's IV words 0..3 (the state's second row). */
static const uint32_t B3_IV[4] = {0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u,
                                  0xA54FF53Au};

static inline uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}
static inline uint32_t rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}
static inline int popcount32(uint32_t x) {
#if defined(__GNUC__)
    return __builtin_popcount(x);
#else
    int n = 0;
    while (x) {
        x &= x - 1;
        n++;
    }
    return n;
#endif
}

static inline void cqr(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
    *a += *b;
    *d ^= *a;
    *d = rotl32(*d, 16);
    *c += *d;
    *b ^= *c;
    *b = rotl32(*b, 12);
    *a += *b;
    *d ^= *a;
    *d = rotl32(*d, 8);
    *c += *d;
    *b ^= *c;
    *b = rotl32(*b, 7);
}

/* HChaCha20 with `rounds` total rounds (each a column+diagonal double round).
 * `rounds` is even; 20 is the standard function. Output: words 0..3, 12..15. */
static void hchacha(uint32_t out[MAX_WORDS], const uint32_t key[8],
                    const uint32_t nonce[4], int rounds) {
    uint32_t x[16];
    memcpy(x, CHACHA_CONST, sizeof CHACHA_CONST);
    memcpy(x + 4, key, 8 * sizeof(uint32_t));
    memcpy(x + 12, nonce, 4 * sizeof(uint32_t));
    for (int r = 0; r < rounds / 2; r++) {
        cqr(&x[0], &x[4], &x[8], &x[12]);
        cqr(&x[1], &x[5], &x[9], &x[13]);
        cqr(&x[2], &x[6], &x[10], &x[14]);
        cqr(&x[3], &x[7], &x[11], &x[15]);
        cqr(&x[0], &x[5], &x[10], &x[15]);
        cqr(&x[1], &x[6], &x[11], &x[12]);
        cqr(&x[2], &x[7], &x[8], &x[13]);
        cqr(&x[3], &x[4], &x[9], &x[14]);
    }
    out[0] = x[0];
    out[1] = x[1];
    out[2] = x[2];
    out[3] = x[3];
    out[4] = x[12];
    out[5] = x[13];
    out[6] = x[14];
    out[7] = x[15];
}

static inline void bg(uint32_t v[16], int a, int b, int c, int d, uint32_t mx,
                      uint32_t my) {
    v[a] = v[a] + v[b] + mx;
    v[d] = rotr32(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];
    v[b] = rotr32(v[b] ^ v[c], 12);
    v[a] = v[a] + v[b] + my;
    v[d] = rotr32(v[d] ^ v[a], 8);
    v[c] = v[c] + v[d];
    v[b] = rotr32(v[b] ^ v[c], 7);
}

static void b3_round(uint32_t v[16], const uint32_t m[16]) {
    bg(v, 0, 4, 8, 12, m[0], m[1]);
    bg(v, 1, 5, 9, 13, m[2], m[3]);
    bg(v, 2, 6, 10, 14, m[4], m[5]);
    bg(v, 3, 7, 11, 15, m[6], m[7]);
    bg(v, 0, 5, 10, 15, m[8], m[9]);
    bg(v, 1, 6, 11, 12, m[10], m[11]);
    bg(v, 2, 7, 8, 13, m[12], m[13]);
    bg(v, 3, 4, 9, 14, m[14], m[15]);
}

static void b3_permute(uint32_t m[16]) {
    static const int P[16] = {2, 6, 3, 10, 7, 0, 4, 13,
                              1, 11, 12, 5, 9, 14, 15, 8};
    uint32_t t[16];
    for (int i = 0; i < 16; i++) {
        t[i] = m[P[i]];
    }
    memcpy(m, t, sizeof t);
}

/* BLAKE3 compression with `rounds` rounds (7 is the standard count). Keyed
 * mode: `cv` is the 8-word key-derived chaining value, flags = KEYED_HASH,
 * counter = 0, block_len = 64. Output: the first 8 words of the root XOF,
 * i.e. v[i] ^ v[i+8]. */
static void b3_compress(uint32_t out[MAX_WORDS], const uint32_t cv[8],
                        const uint32_t block[16], int rounds) {
    uint32_t v[16];
    uint32_t m[16];
    memcpy(v, cv, 8 * sizeof(uint32_t));
    v[8] = B3_IV[0];
    v[9] = B3_IV[1];
    v[10] = B3_IV[2];
    v[11] = B3_IV[3];
    v[12] = 0;      /* counter low */
    v[13] = 0;      /* counter high */
    v[14] = 64;     /* block_len */
    v[15] = 16;     /* KEYED_HASH */
    memcpy(m, block, 16 * sizeof(uint32_t));
    for (int r = 0; r < rounds; r++) {
        b3_round(v, m);
        if (r + 1 < rounds) {
            b3_permute(m);
        }
    }
    for (int i = 0; i < 8; i++) {
        out[i] = v[i] ^ v[i + 8];
    }
}

static inline uint64_t splitmix64(uint64_t *s) {
    uint64_t z = (*s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
static inline uint32_t rnd32(uint64_t *s) {
    return (uint32_t)(splitmix64(s) >> 32);
}

enum { ALG_HCHACHA = 0, ALG_B3 = 1 };
enum { MODE_AVALANCHE = 0, MODE_COLLISIONS = 1, MODE_PREIMAGE = 2, MODE_KAT = 3 };

typedef struct {
    int alg;
    int rounds;
    uint64_t trials;  /* per thread: avalanche */
    uint64_t samples; /* per thread: accepted collision samples */
    int kbits;        /* preimage prefix */
    uint64_t seed;
    /* results */
    uint32_t key_or[8], key_and[8];
    uint32_t msg_or[8], msg_and[8];
    uint64_t key_word_zero[8], msg_word_zero[8];
    uint64_t key_zero_full, msg_zero_full;
    uint64_t key_wsum, msg_wsum;
    uint64_t key_le16, key_le32, key_le64;
    uint64_t msg_le16, msg_le32, msg_le64;
    int key_wmin, msg_wmin;
    uint64_t collisions;
    uint64_t accepted;
    uint64_t pre_trials, pre_hits;
} Job;

static inline void primitive(int alg, int rounds, const uint32_t key[8],
                             const uint32_t nonce[4], const uint32_t block[16],
                             uint32_t out[8]) {
    if (alg == ALG_HCHACHA) {
        hchacha(out, key, nonce, rounds);
    } else {
        b3_compress(out, key, block, rounds);
    }
}

static void run_avalanche(Job *j) {
    uint64_t s = j->seed;
    uint32_t key[8], nonce[4], block[16], a[8], b[8];
    for (int w = 0; w < 8; w++) {
        j->key_or[w] = 0;
        j->key_and[w] = 0xFFFFFFFFu;
        j->msg_or[w] = 0;
        j->msg_and[w] = 0xFFFFFFFFu;
    }
    memset(j->key_word_zero, 0, sizeof j->key_word_zero);
    memset(j->msg_word_zero, 0, sizeof j->msg_word_zero);
    j->key_wsum = 0;
    j->msg_wsum = 0;
    j->key_le16 = j->key_le32 = j->key_le64 = 0;
    j->msg_le16 = j->msg_le32 = j->msg_le64 = 0;
    j->key_wmin = 256;
    j->msg_wmin = 256;
    for (uint64_t t = 0; t < j->trials; t++) {
        for (int i = 0; i < 8; i++) key[i] = rnd32(&s);
        for (int i = 0; i < 4; i++) nonce[i] = rnd32(&s);
        for (int i = 0; i < 16; i++) block[i] = rnd32(&s);

        /* Key direction: one bit of key word 0. */
        primitive(j->alg, j->rounds, key, nonce, block, a);
        key[0] ^= 1u;
        primitive(j->alg, j->rounds, key, nonce, block, b);
        key[0] ^= 1u;
        int all_zero = 1;
        int weight = 0;
        for (int w = 0; w < 8; w++) {
            uint32_t d = a[w] ^ b[w];
            weight += popcount32(d);
            j->key_or[w] |= d;
            j->key_and[w] &= d;
            if (d == 0) {
                j->key_word_zero[w]++;
            } else {
                all_zero = 0;
            }
        }
        j->key_wsum += (uint64_t)weight;
        if (weight < j->key_wmin) j->key_wmin = weight;
        if (weight <= 16) j->key_le16++;
        if (weight <= 32) j->key_le32++;
        if (weight <= 64) j->key_le64++;
        if (all_zero) j->key_zero_full++;

        /* Input direction: one bit of nonce word 0 (HChaCha) or block word 0
         * (BLAKE3 compression). */
        if (j->alg == ALG_HCHACHA) {
            primitive(j->alg, j->rounds, key, nonce, block, a);
            nonce[0] ^= 1u;
            primitive(j->alg, j->rounds, key, nonce, block, b);
            nonce[0] ^= 1u;
        } else {
            primitive(j->alg, j->rounds, key, nonce, block, a);
            block[0] ^= 1u;
            primitive(j->alg, j->rounds, key, nonce, block, b);
            block[0] ^= 1u;
        }
        all_zero = 1;
        weight = 0;
        for (int w = 0; w < 8; w++) {
            uint32_t d = a[w] ^ b[w];
            weight += popcount32(d);
            j->msg_or[w] |= d;
            j->msg_and[w] &= d;
            if (d == 0) {
                j->msg_word_zero[w]++;
            } else {
                all_zero = 0;
            }
        }
        j->msg_wsum += (uint64_t)weight;
        if (weight < j->msg_wmin) j->msg_wmin = weight;
        if (weight <= 16) j->msg_le16++;
        if (weight <= 32) j->msg_le32++;
        if (weight <= 64) j->msg_le64++;
        if (all_zero) j->msg_zero_full++;
    }
}

static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

/* Each worker counts only outputs whose top 3 bits equal its id, so worker
 * partitions are disjoint in output space and cross-worker collisions cannot
 * be double-counted or missed: the aggregate is exactly the birthday count
 * over the full 32-bit range, with each worker sampling 2^29 values. */
static void run_collisions(Job *j, int tid) {
    uint64_t s = j->seed;
    uint32_t key[8], nonce[4], block[16], out[8];
    uint32_t *vals = malloc(j->samples * sizeof(uint32_t));
    if (!vals) {
        perror("malloc");
        exit(2);
    }
    uint64_t n = 0;
    uint64_t generated = 0;
    uint64_t gen_cap = j->samples * 64 + 1024;
    while (n < j->samples && generated < gen_cap) {
        generated++;
        for (int i = 0; i < 8; i++) key[i] = rnd32(&s);
        for (int i = 0; i < 4; i++) nonce[i] = rnd32(&s);
        for (int i = 0; i < 16; i++) block[i] = rnd32(&s);
        primitive(j->alg, j->rounds, key, nonce, block, out);
        if ((out[0] >> 29) == (uint32_t)tid) {
            vals[n++] = out[0] & 0x1FFFFFFFu;
        }
    }
    qsort(vals, n, sizeof(uint32_t), cmp_u32);
    uint64_t collisions = 0, run = 1;
    for (uint64_t i = 1; i < n; i++) {
        if (vals[i] == vals[i - 1]) {
            run++;
        } else {
            collisions += run * (run - 1) / 2;
            run = 1;
        }
    }
    collisions += run * (run - 1) / 2;
    j->collisions = collisions;
    j->accepted = n;
    free(vals);
}

static void run_preimage(Job *j) {
    uint64_t s = j->seed;
    uint32_t key[8], nonce[4], block[16], out[8];
    uint32_t mask = (j->kbits >= 32) ? 0xFFFFFFFFu : ((1u << j->kbits) - 1u);
    uint64_t cap = (j->kbits <= 24) ? (UINT64_C(1) << (j->kbits + 6))
                                    : (UINT64_C(1) << 30);
    uint64_t t = 0;
    for (; t < cap; t++) {
        for (int i = 0; i < 8; i++) key[i] = rnd32(&s);
        for (int i = 0; i < 4; i++) nonce[i] = rnd32(&s);
        for (int i = 0; i < 16; i++) block[i] = rnd32(&s);
        primitive(j->alg, j->rounds, key, nonce, block, out);
        if ((out[0] & mask) == 0) {
            j->pre_trials += t + 1;
            j->pre_hits++;
            break;
        }
    }
    if (t == cap) {
        /* No hit inside the cap: charge the cap to the expectation rather than
         * pretending a hit was observed. */
        j->pre_trials += cap;
    }
}

typedef struct {
    Job *job;
    int tid;
    int mode;
} Task;

static void *task_worker(void *arg) {
    Task *t = arg;
    switch (t->mode) {
        case MODE_AVALANCHE:
            run_avalanche(t->job);
            break;
        case MODE_COLLISIONS:
            run_collisions(t->job, t->tid);
            break;
        case MODE_PREIMAGE:
            run_preimage(t->job);
            break;
        default:
            break;
    }
    return NULL;
}

static void dispatch(Job *jobs, int threads, int mode) {
    pthread_t th[MAX_THREADS];
    Task tasks[MAX_THREADS];
    for (int i = 0; i < threads; i++) {
        tasks[i].job = &jobs[i];
        tasks[i].tid = i;
        tasks[i].mode = mode;
        if (pthread_create(&th[i], NULL, task_worker, &tasks[i]) != 0) {
            perror("pthread_create");
            exit(2);
        }
    }
    for (int i = 0; i < threads; i++) {
        pthread_join(th[i], NULL);
    }
}

static const int HCHACHA_ROUNDS[] = {2, 4, 6, 8, 10, 12, 14, 16, 18, 20};
static const int B3_ROUNDS[] = {1, 2, 3, 4, 5, 6, 7};

static int rounds_for(int alg, int *out) {
    if (alg == ALG_HCHACHA) {
        memcpy(out, HCHACHA_ROUNDS, sizeof HCHACHA_ROUNDS);
        return (int)(sizeof HCHACHA_ROUNDS / sizeof HCHACHA_ROUNDS[0]);
    }
    memcpy(out, B3_ROUNDS, sizeof B3_ROUNDS);
    return (int)(sizeof B3_ROUNDS / sizeof B3_ROUNDS[0]);
}

static void aggregate_avalanche(Job *jobs, int threads, int rounds, int alg) {
    uint32_t key_or[8], key_and[8], msg_or[8], msg_and[8];
    uint64_t key_wz[8] = {0}, msg_wz[8] = {0};
    uint64_t total = 0, key_full = 0, msg_full = 0;
    uint64_t key_wsum = 0, msg_wsum = 0;
    uint64_t key_le16 = 0, key_le32 = 0, key_le64 = 0;
    uint64_t msg_le16 = 0, msg_le32 = 0, msg_le64 = 0;
    int key_wmin = 256, msg_wmin = 256;
    for (int w = 0; w < 8; w++) {
        key_or[w] = 0;
        key_and[w] = 0xFFFFFFFFu;
        msg_or[w] = 0;
        msg_and[w] = 0xFFFFFFFFu;
    }
    for (int t = 0; t < threads; t++) {
        total += jobs[t].trials;
        key_full += jobs[t].key_zero_full;
        msg_full += jobs[t].msg_zero_full;
        key_wsum += jobs[t].key_wsum;
        msg_wsum += jobs[t].msg_wsum;
        key_le16 += jobs[t].key_le16;
        key_le32 += jobs[t].key_le32;
        key_le64 += jobs[t].key_le64;
        msg_le16 += jobs[t].msg_le16;
        msg_le32 += jobs[t].msg_le32;
        msg_le64 += jobs[t].msg_le64;
        if (jobs[t].key_wmin < key_wmin) key_wmin = jobs[t].key_wmin;
        if (jobs[t].msg_wmin < msg_wmin) msg_wmin = jobs[t].msg_wmin;
        for (int w = 0; w < 8; w++) {
            key_or[w] |= jobs[t].key_or[w];
            key_and[w] &= jobs[t].key_and[w];
            msg_or[w] |= jobs[t].msg_or[w];
            msg_and[w] &= jobs[t].msg_and[w];
            key_wz[w] += jobs[t].key_word_zero[w];
            msg_wz[w] += jobs[t].msg_word_zero[w];
        }
    }
    int key_never = 0, key_always = 0, msg_never = 0, msg_always = 0;
    uint64_t key_wz_max = 0, msg_wz_max = 0;
    for (int w = 0; w < 8; w++) {
        key_never += popcount32(~key_or[w]);
        key_always += popcount32(key_and[w]);
        msg_never += popcount32(~msg_or[w]);
        msg_always += popcount32(msg_and[w]);
        if (key_wz[w] > key_wz_max) key_wz_max = key_wz[w];
        if (msg_wz[w] > msg_wz_max) msg_wz_max = msg_wz[w];
    }
    printf("{\"alg\":\"%s\",\"rounds\":%d,\"mode\":\"avalanche\","
           "\"trials\":%" PRIu64 ",\"key_never\":%d,\"key_always\":%d,"
           "\"msg_never\":%d,\"msg_always\":%d,"
           "\"key_word_zero_max\":%" PRIu64 ",\"msg_word_zero_max\":%" PRIu64
           ",\"key_zero_full\":%" PRIu64 ",\"msg_zero_full\":%" PRIu64
           ",\"key_wmean\":%.3f,\"msg_wmean\":%.3f,"
           "\"key_wmin\":%d,\"msg_wmin\":%d,"
           "\"key_le16\":%" PRIu64 ",\"key_le32\":%" PRIu64
           ",\"key_le64\":%" PRIu64 ",\"msg_le16\":%" PRIu64
           ",\"msg_le32\":%" PRIu64 ",\"msg_le64\":%" PRIu64 "}\n",
           alg == ALG_HCHACHA ? "hchacha" : "b3", rounds, total, key_never,
           key_always, msg_never, msg_always, key_wz_max, msg_wz_max, key_full,
           msg_full, (double)key_wsum / (double)total,
           (double)msg_wsum / (double)total, key_wmin, msg_wmin, key_le16,
           key_le32, key_le64, msg_le16, msg_le32, msg_le64);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr,
                "usage: %s <hchacha|b3> <avalanche|collisions|preimage|kat> "
                "[--threads N] [--trials N] [--samples N] [--bits K] "
                "[--count N] [--seed S]\n",
                argv[0]);
        return 2;
    }
    int alg = strcmp(argv[1], "hchacha") == 0 ? ALG_HCHACHA : ALG_B3;
    int mode;
    if (strcmp(argv[2], "avalanche") == 0) {
        mode = MODE_AVALANCHE;
    } else if (strcmp(argv[2], "collisions") == 0) {
        mode = MODE_COLLISIONS;
    } else if (strcmp(argv[2], "preimage") == 0) {
        mode = MODE_PREIMAGE;
    } else if (strcmp(argv[2], "kat") == 0) {
        mode = MODE_KAT;
    } else {
        fprintf(stderr, "unknown mode %s\n", argv[2]);
        return 2;
    }

    int threads = 8;
    uint64_t trials = UINT64_C(1) << 20;
    uint64_t samples = UINT64_C(1) << 19;
    int kbits = 16;
    int count = 4;
    uint64_t base_seed = 0xC0FFEE123456789ULL;
    for (int i = 3; i + 1 < argc; i += 2) {
        if (strcmp(argv[i], "--threads") == 0) {
            threads = atoi(argv[i + 1]);
        } else if (strcmp(argv[i], "--trials") == 0) {
            trials = strtoull(argv[i + 1], NULL, 0);
        } else if (strcmp(argv[i], "--samples") == 0) {
            samples = strtoull(argv[i + 1], NULL, 0);
        } else if (strcmp(argv[i], "--bits") == 0) {
            kbits = atoi(argv[i + 1]);
        } else if (strcmp(argv[i], "--count") == 0) {
            count = atoi(argv[i + 1]);
        } else if (strcmp(argv[i], "--seed") == 0) {
            base_seed = strtoull(argv[i + 1], NULL, 0);
        } else {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 2;
        }
    }
    if (threads < 1 || threads > MAX_THREADS) {
        fprintf(stderr, "threads must be 1..%d\n", MAX_THREADS);
        return 2;
    }

    if (mode == MODE_KAT) {
        uint64_t s = base_seed;
        for (int i = 0; i < count; i++) {
            uint32_t key[8], nonce[4], block[16], out[8];
            for (int w = 0; w < 8; w++) key[w] = rnd32(&s);
            for (int w = 0; w < 4; w++) nonce[w] = rnd32(&s);
            for (int w = 0; w < 16; w++) block[w] = rnd32(&s);
            int rounds = (alg == ALG_HCHACHA) ? 20 : 7;
            primitive(alg, rounds, key, nonce, block, out);
            printf("{\"alg\":\"%s\",\"mode\":\"kat\",\"rounds\":%d,",
                   alg == ALG_HCHACHA ? "hchacha" : "b3", rounds);
            printf("\"key\":\"");
            for (int w = 0; w < 8; w++) printf("%08x", key[w]);
            printf("\",\"nonce\":\"");
            for (int w = 0; w < 4; w++) printf("%08x", nonce[w]);
            printf("\",\"block\":\"");
            for (int w = 0; w < 16; w++) printf("%08x", block[w]);
            printf("\",\"out\":\"");
            for (int w = 0; w < 8; w++) printf("%08x", out[w]);
            printf("\"}\n");
        }
        return 0;
    }

    int rlist[16];
    int nr = rounds_for(alg, rlist);
    Job *jobs = calloc((size_t)threads, sizeof(Job));
    if (!jobs) {
        perror("calloc");
        return 2;
    }
    for (int ri = 0; ri < nr; ri++) {
        for (int t = 0; t < threads; t++) {
            Job *j = &jobs[t];
            memset(j, 0, sizeof *j);
            j->alg = alg;
            j->rounds = rlist[ri];
            j->kbits = kbits;
            j->seed = base_seed ^ ((uint64_t)rlist[ri] << 32) ^
                      ((uint64_t)t * 0x9E3779B97F4A7C15ULL) ^ 0xABCDEF;
            if (mode == MODE_AVALANCHE) {
                j->trials = trials / (uint64_t)threads;
            } else if (mode == MODE_COLLISIONS) {
                j->samples = samples / (uint64_t)threads;
            }
        }
        dispatch(jobs, threads, mode);
        if (mode == MODE_AVALANCHE) {
            aggregate_avalanche(jobs, threads, rlist[ri], alg);
        } else if (mode == MODE_COLLISIONS) {
            uint64_t collisions = 0, n = 0;
            double expected = 0.0;
            for (int t = 0; t < threads; t++) {
                collisions += jobs[t].collisions;
                n += jobs[t].accepted;
                expected +=
                    (double)jobs[t].accepted *
                    ((double)jobs[t].accepted - 1.0) / 2.0 /
                    (double)(UINT64_C(1) << 29);
            }
            printf("{\"alg\":\"%s\",\"rounds\":%d,\"mode\":\"collisions\","
                   "\"samples\":%" PRIu64 ",\"collisions\":%" PRIu64
                   ",\"expected\":%.6f}\n",
                   alg == ALG_HCHACHA ? "hchacha" : "b3", rlist[ri], n,
                   collisions, expected);
        } else if (mode == MODE_PREIMAGE) {
            uint64_t trials_sum = 0, hits = 0;
            for (int t = 0; t < threads; t++) {
                trials_sum += jobs[t].pre_trials;
                hits += jobs[t].pre_hits;
            }
            double mean = hits ? (double)trials_sum / (double)hits : 0.0;
            printf("{\"alg\":\"%s\",\"rounds\":%d,\"mode\":\"preimage\","
                   "\"bits\":%d,\"trials\":%" PRIu64 ",\"hits\":%" PRIu64
                   ",\"mean_trials\":%.3f}\n",
                   alg == ALG_HCHACHA ? "hchacha" : "b3", rlist[ri], kbits,
                   trials_sum, hits, mean);
        }
    }
    free(jobs);
    return 0;
}
