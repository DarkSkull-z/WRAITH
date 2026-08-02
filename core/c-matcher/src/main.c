/*
 * main.c — CLI front-end for the WRAITH matcher engine.
 *
 * Usage:
 *   wraith-match --templates <dir> [--template <file> ...]
 *                --responses <file.json> [--response '...json...']
 *                [-o output.json]
 *
 * The responses file is a JSON array of {url, status_code, body} objects, one
 * per line or as a single array — we accept both since we parse scalars with a
 * tolerant extractor.
 */

#include "wraith_match.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>

static void usage(FILE *out) {
    fprintf(out,
        "wraith-match %s — template matching engine\n\n"
        "Usage:\n"
        "  wraith-match --templates <dir> [--template <file>] \\\n"
        "               --responses <file.json> [-o output.json] [--ndjson]\n\n"
        "Options:\n"
        "  -T, --templates <dir>   load every .yaml/.yml under <dir>\n"
        "  -t, --template <file>   load a single template file (repeatable)\n"
        "  -R, --responses <file>  JSON file with an array of responses\n"
        "  -r, --response '<json>' inline response JSON (repeatable)\n"
        "  -o, --output <file>     write JSON report to file (default: stdout)\n"
        "      --ndjson            responses file is newline-delimited JSON\n"
        "  -v, --version           print version and exit\n"
        "  -h, --help              show this help\n",
        wmatch_version());
}

/* Read an entire file into a malloc'd buffer. Returns NULL on error. */
static char *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[rd] = '\0';
    if (out_len) *out_len = rd;
    return buf;
}

/* Split a buffer into individual JSON objects, tolerating both a JSON array
 * and newline-delimited JSON. Calls cb for each extracted object. */
typedef void (*ObjCallback)(const char *obj, size_t len, void *user);

static void split_json_objects(const char *src, size_t len, ObjCallback cb, void *user) {
    size_t i = 0;
    while (i < len) {
        /* skip whitespace and array separators */
        while (i < len) {
            char c = src[i];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == '[' || c == ']') {
                i++;
            } else {
                break;
            }
        }
        if (i >= len) break;
        if (src[i] != '{') { i++; continue; }
        /* find the matching close brace */
        int depth = 0;
        size_t start = i;
        int in_str = 0;
        int esc = 0;
        while (i < len) {
            char c = src[i];
            if (in_str) {
                if (esc) esc = 0;
                else if (c == '\\') esc = 1;
                else if (c == '"') in_str = 0;
            } else {
                if (c == '"') in_str = 1;
                else if (c == '{') depth++;
                else if (c == '}') {
                    depth--;
                    if (depth == 0) { i++; break; }
                }
            }
            i++;
        }
        cb(src + start, i - start, user);
    }
}

typedef struct {
    WMatchEngine *eng;
    int count;
} Ctx;

static void add_response_cb(const char *obj, size_t len, void *user) {
    Ctx *ctx = (Ctx *)user;
    if (wmatch_engine_add_response_json(ctx->eng, obj, len) == WM_OK) {
        ctx->count++;
    }
}

int main(int argc, char **argv) {
    const char *templates_dir = NULL;
    const char *responses_file = NULL;
    const char *output_file = NULL;
    int ndjson = 0;
    /* collect repeated --template / --response args */
    const char *single_templates[64];
    int n_single_templates = 0;
    const char *inline_responses[64];
    int n_inline_responses = 0;

    static struct option longopts[] = {
        {"templates", required_argument, NULL, 'T'},
        {"template", required_argument, NULL, 't'},
        {"responses", required_argument, NULL, 'R'},
        {"response", required_argument, NULL, 'r'},
        {"output", required_argument, NULL, 'o'},
        {"ndjson", no_argument, NULL, 'N'},
        {"version", no_argument, NULL, 'v'},
        {"help", no_argument, NULL, 'h'},
        {0, 0, 0, 0}
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "T:t:R:r:o:Nvh", longopts, NULL)) != -1) {
        switch (opt) {
        case 'T': templates_dir = optarg; break;
        case 't':
            if (n_single_templates < 64) single_templates[n_single_templates++] = optarg;
            break;
        case 'R': responses_file = optarg; break;
        case 'r':
            if (n_inline_responses < 64) inline_responses[n_inline_responses++] = optarg;
            break;
        case 'o': output_file = optarg; break;
        case 'N': ndjson = 1; break;
        case 'v':
            printf("wraith-match %s\n", wmatch_version());
            return 0;
        case 'h':
            usage(stdout);
            return 0;
        default:
            usage(stderr);
            return 2;
        }
    }
    (void)ndjson;

    if (!templates_dir && n_single_templates == 0) {
        fprintf(stderr, "error: --templates or --template is required\n");
        usage(stderr);
        return 2;
    }
    if (!responses_file && n_inline_responses == 0) {
        fprintf(stderr, "error: --responses or --response is required\n");
        usage(stderr);
        return 2;
    }

    WMatchEngine *eng = wmatch_engine_new();
    if (!eng) {
        fprintf(stderr, "error: engine init failed\n");
        return 1;
    }

    /* --- load templates --- */
    if (templates_dir) {
        int n = wmatch_engine_load_dir(eng, templates_dir);
        if (n < 0) {
            fprintf(stderr, "error: cannot read templates dir '%s'\n", templates_dir);
            wmatch_engine_free(eng);
            return 1;
        }
        fprintf(stderr, "loaded %d templates from %s\n", n, templates_dir);
    }
    for (int i = 0; i < n_single_templates; i++) {
        size_t flen = 0;
        char *buf = read_file(single_templates[i], &flen);
        if (!buf) {
            fprintf(stderr, "warning: cannot read template '%s'\n", single_templates[i]);
            continue;
        }
        if (wmatch_engine_add_template_yaml(eng, buf, flen) != WM_OK) {
            fprintf(stderr, "warning: failed to parse template '%s'\n", single_templates[i]);
        }
        free(buf);
    }

    /* --- load responses --- */
    Ctx ctx = { eng, 0 };
    if (responses_file) {
        size_t flen = 0;
        char *buf = read_file(responses_file, &flen);
        if (!buf) {
            fprintf(stderr, "error: cannot read responses '%s'\n", responses_file);
            wmatch_engine_free(eng);
            return 1;
        }
        split_json_objects(buf, flen, add_response_cb, &ctx);
        free(buf);
    }
    for (int i = 0; i < n_inline_responses; i++) {
        add_response_cb(inline_responses[i], strlen(inline_responses[i]), &ctx);
    }

    fprintf(stderr, "loaded %zu templates, %d responses\n",
            wmatch_engine_template_count(eng), ctx.count);

    /* --- run --- */
    long matches = wmatch_engine_run(eng);
    if (matches < 0) {
        fprintf(stderr, "error: matcher run failed (status %ld)\n", matches);
        wmatch_engine_free(eng);
        return 1;
    }
    fprintf(stderr, "found %ld matches\n", matches);

    /* --- emit --- */
    FILE *out = output_file ? fopen(output_file, "wb") : stdout;
    if (!out) {
        fprintf(stderr, "error: cannot open output '%s'\n", output_file);
        wmatch_engine_free(eng);
        return 1;
    }
    WMatchStatus st = wmatch_engine_emit_json(eng, out);
    if (output_file && out != stdout) fclose(out);
    wmatch_engine_free(eng);
    return st == WM_OK ? 0 : 1;
}
