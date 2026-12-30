/*
 * fastcap.c — Zero-dependency streaming box-filter downsampler for Android `screencap`.
 *
 * Reads raw RGBA_8888 frames from stdin (`screencap`), performs exact integer
 * area/box-average downsampling row-band by row-band to target_width, and writes:
 *   [4B magic "FCAP"][4B uint32 ow][4B uint32 oh][4B uint32 channels=3]
 *   followed by (ow * oh * 3) raw RGB24 bytes to stdout.
 *
 * Designed to compile natively on TaishanPi RK3576 (aarch64) with `gcc -O3 -static`
 * and execute transiently in `/data/local/tmp` on arm64 Android devices (removed on close).
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define FASTCAP_MAGIC 0x50414346u /* "FCAP" little-endian */
#define MAX_DIM 16384u

static int read_full(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_full(int fd, const uint8_t *buf, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, buf + sent, n - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

int main(int argc, char **argv) {
    uint32_t target_w = 540;
    uint32_t hdr_bytes = 16;

    if (argc >= 2) {
        long v = strtol(argv[1], NULL, 10);
        if (v < 0 || v > (long)MAX_DIM) return 2;
        target_w = (uint32_t)v;
    }
    if (argc >= 3) {
        long h = strtol(argv[2], NULL, 10);
        if (h != 12 && h != 16) return 2;
        hdr_bytes = (uint32_t)h;
    }

    uint32_t hdr[4] = {0, 0, 0, 0};
    if (read_full(STDIN_FILENO, (uint8_t *)hdr, hdr_bytes) != 0) {
        return 3;
    }

    uint32_t w = hdr[0];
    uint32_t h = hdr[1];
    uint32_t fmt = hdr[2];
    if (w == 0 || h == 0 || w > MAX_DIM || h > MAX_DIM || fmt != 1u) {
        return 4;
    }

    uint32_t ow = (target_w > 0 && target_w < w) ? target_w : w;
    uint32_t oh = (uint32_t)(((uint64_t)h * (uint64_t)ow) / (uint64_t)w);
    if (oh == 0) oh = 1;
    if (oh > h) oh = h;

    uint32_t out_hdr[4] = {FASTCAP_MAGIC, ow, oh, 3u};
    if (write_full(STDOUT_FILENO, (const uint8_t *)out_hdr, sizeof(out_hdr)) != 0) {
        return 5;
    }

    size_t in_row_bytes = (size_t)w * 4u;
    size_t out_row_bytes = (size_t)ow * 3u;
    uint8_t *in_row = (uint8_t *)malloc(in_row_bytes);
    uint8_t *out_row = (uint8_t *)malloc(out_row_bytes);
    uint32_t *acc = (uint32_t *)malloc((size_t)ow * 3u * sizeof(uint32_t));
    uint32_t *x_start = (uint32_t *)malloc(((size_t)ow + 1u) * sizeof(uint32_t));
    if (!in_row || !out_row || !acc || !x_start) {
        free(in_row);
        free(out_row);
        free(acc);
        free(x_start);
        return 6;
    }

    for (uint32_t ox = 0; ox <= ow; ox++) {
        x_start[ox] = (uint32_t)(((uint64_t)ox * (uint64_t)w) / (uint64_t)ow);
    }

    uint32_t cur_in_y = 0;
    int rc = 0;
    for (uint32_t oy = 0; oy < oh; oy++) {
        uint32_t y0 = (uint32_t)(((uint64_t)oy * (uint64_t)h) / (uint64_t)oh);
        uint32_t y1 = (uint32_t)(((uint64_t)(oy + 1u) * (uint64_t)h) / (uint64_t)oh);
        if (y1 <= y0) y1 = y0 + 1u;
        if (y1 > h) y1 = h;

        while (cur_in_y < y0) {
            if (read_full(STDIN_FILENO, in_row, in_row_bytes) != 0) {
                rc = 7;
                goto cleanup;
            }
            cur_in_y++;
        }

        memset(acc, 0, (size_t)ow * 3u * sizeof(uint32_t));
        uint32_t y_cnt = y1 - y0;

        for (uint32_t iy = y0; iy < y1; iy++) {
            if (read_full(STDIN_FILENO, in_row, in_row_bytes) != 0) {
                rc = 7;
                goto cleanup;
            }
            cur_in_y++;
            for (uint32_t ox = 0; ox < ow; ox++) {
                uint32_t x0 = x_start[ox];
                uint32_t x1 = x_start[ox + 1u];
                if (x1 <= x0) x1 = x0 + 1u;
                uint32_t r = 0, g = 0, b = 0;
                const uint8_t *p = in_row + (size_t)x0 * 4u;
                for (uint32_t ix = x0; ix < x1; ix++, p += 4) {
                    r += p[0];
                    g += p[1];
                    b += p[2];
                }
                size_t idx = (size_t)ox * 3u;
                acc[idx] += r;
                acc[idx + 1u] += g;
                acc[idx + 2u] += b;
            }
        }

        for (uint32_t ox = 0; ox < ow; ox++) {
            uint32_t x_cnt = x_start[ox + 1u] - x_start[ox];
            if (x_cnt == 0) x_cnt = 1u;
            uint32_t area = x_cnt * y_cnt;
            uint32_t half = area >> 1;
            size_t idx = (size_t)ox * 3u;
            out_row[idx] = (uint8_t)((acc[idx] + half) / area);
            out_row[idx + 1u] = (uint8_t)((acc[idx + 1u] + half) / area);
            out_row[idx + 2u] = (uint8_t)((acc[idx + 2u] + half) / area);
        }

        if (write_full(STDOUT_FILENO, out_row, out_row_bytes) != 0) {
            rc = 8;
            goto cleanup;
        }
    }

    /* Drain any trailing bytes cleanly so upstream screencap exits 0 without SIGPIPE */
    while (cur_in_y < h) {
        if (read_full(STDIN_FILENO, in_row, in_row_bytes) != 0) break;
        cur_in_y++;
    }

cleanup:
    free(in_row);
    free(out_row);
    free(acc);
    free(x_start);
    return rc;
}
