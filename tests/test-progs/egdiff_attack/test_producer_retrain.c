/*
 * Producer retraining stress: one target load first correlates with load A,
 * then with load B, with the same distance and difference. The trace checker
 * verifies that switching producers polls and clears trust, and also records
 * whether sustained training can eventually trust B.
 */
#include <stdint.h>
#include <stdio.h>

#define N 6000
#define TRAIN_A 2000

static volatile uint64_t a[N], b[N], noise[N], target[N];

__attribute__((noinline, noclone))
static uint64_t load_a(unsigned i) { return a[i]; }

__attribute__((noinline, noclone))
static uint64_t load_b(unsigned i) { return b[i]; }

__attribute__((noinline, noclone))
static uint64_t load_noise(unsigned i) { return noise[i]; }

__attribute__((noinline, noclone))
static uint64_t load_target(unsigned i) { return target[i]; }

static uint64_t mix(uint64_t x)
{
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

int main(void)
{
    for (unsigned i = 0; i < N; ++i) {
        a[i] = mix(i + 11);
        b[i] = mix(i + 0x9000);
        noise[i] = mix(i + 0x770000);
        target[i] = a[i] + 40;
    }

    uint64_t sink = 0;
    for (unsigned i = 0; i < TRAIN_A; ++i) {
        sink += load_a(i);
        sink += load_noise(i);
        sink += load_target(i);
    }

    /* Switch the target array before phase B so no extra B load is inserted
     * between the intended producer and target in the measured loop. */
    for (unsigned i = TRAIN_A; i < N; ++i)
        target[i] = b[i] + 40;

    for (unsigned i = TRAIN_A; i < N; ++i) {
        sink += load_b(i);
        sink += load_noise(i);
        sink += load_target(i);
    }
    printf("producer-retrain sink=%llu\n", (unsigned long long)sink);
    return 0;
}
