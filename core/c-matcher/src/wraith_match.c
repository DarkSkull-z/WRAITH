/*
 * wraith_match.c — implementation of the WRAITH template-matching engine.
 *
 * Loads Nuclei-like YAML templates + JSON HTTP responses, runs matchers
 * (status, word, regex, size), and emits matched findings as JSON.
 *
 * Regex support uses POSIX ERE (regex.h, part of libc) so the engine has no
 * external library dependency. POSIX ERE is a subset of PCRE — sufficient for
 * our detection templates.
 */

#include "wraith_match.h"
#include "yaml.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <dirent.h>
#include <sys/stat.h>
#include <regex.h>

/* ------------------------------------------------------------------ */
/* internal data structures                                            */
/* ------------------------------------------------------------------ */

typedef enum {
    M_STATUS,
    M_WORD,
    M_REGEX,
    M_SIZE,
    M_BINARY
} MatcherKind;

typedef struct {
    MatcherKind kind;
    char *pattern;   /* for WORD / REGEX: the pattern string */
    long numeric;    /* for STATUS / SIZE: numeric value */
    int part_is_all; /* matcher applies to all parts */
    char *part;      /* "all" / "header" / "body" — currently we only support "all" and "body" */
    regex_t re;      /* compiled regex (only when kind == M_REGEX) */
    int re_compiled;
} Matcher;

typedef struct {
    char *name;       /* extractor name */
    char *regex_pat;  /* regex pattern (POSIX ERE) */
    regex_t re;
    int re_compiled;
} Extractor;

struct WMatchTemplate {
    char *id;
    char *name;
    WMatchSeverity severity;
    char *description;
    Matcher *matchers;
    size_t matcher_count;
    /* OR vs AND semantics. For simplicity we implement AND: all matchers must pass. */
    Extractor *extractors;
    size_t extractor_count;
};

typedef struct {
    char *url;
    int status;
    char *body;
    size_t body_len;
    char *raw; /* original JSON for reference */
} Response;

typedef struct {
    char *template_id;
    char *template_name;
    WMatchSeverity severity;
    char *matched_at;   /* URL */
    int status;
    char *extracted;    /* concatenated extractor output, may be NULL */
} Match;

struct WMatchEngine {
    WMatchTemplate **templates;
    size_t template_count;
    size_t template_cap;
    Response *responses;
    size_t response_count;
    size_t response_cap;
    Match *matches;
    size_t match_count;
    size_t match_cap;
};

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

#define WM_VERSION "0.1.0"

const char *wmatch_version(void) { return WM_VERSION; }

static void *wm_xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) { fprintf(stderr, "wraith-match: OOM\n"); abort(); }
    return p;
}

static void *wm_xrealloc(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    if (!q) { fprintf(stderr, "wraith-match: OOM\n"); abort(); }
    return q;
}

static char *wm_strndup(const char *s, size_t n) {
    char *p = wm_xmalloc(n + 1);
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static char *wm_strdup(const char *s) {
    if (!s) return NULL;
    return wm_strndup(s, strlen(s));
}

/* case-insensitive substring search */
static const char *strcasestr_simple(const char *hay, size_t hay_len, const char *needle) {
    size_t ln = strlen(needle);
    if (ln == 0 || hay_len < ln) return NULL;
    for (size_t i = 0; i + ln <= hay_len; i++) {
        size_t j;
        for (j = 0; j < ln; j++) {
            if (tolower((unsigned char)hay[i + j]) != tolower((unsigned char)needle[j])) break;
        }
        if (j == ln) return hay + i;
        /* ASCII-only fold; good enough for our detection strings */
        if (hay[i] == 0) break;
    }
    return NULL;
}

WMatchSeverity wmatch_severity_from_string(const char *s) {
    if (!s) return WM_INFO;
    if (strcmp(s, "critical") == 0) return WM_CRITICAL;
    if (strcmp(s, "high") == 0) return WM_HIGH;
    if (strcmp(s, "medium") == 0) return WM_MEDIUM;
    if (strcmp(s, "low") == 0) return WM_LOW;
    return WM_INFO;
}

const char *wmatch_severity_to_string(WMatchSeverity sev) {
    switch (sev) {
    case WM_CRITICAL: return "critical";
    case WM_HIGH: return "high";
    case WM_MEDIUM: return "medium";
    case WM_LOW: return "low";
    default: return "info";
    }
}

/* ------------------------------------------------------------------ */
/* engine lifecycle                                                    */
/* ------------------------------------------------------------------ */

WMatchEngine *wmatch_engine_new(void) {
    WMatchEngine *e = calloc(1, sizeof(*e));
    return e;
}

static void matcher_free(Matcher *m) {
    free(m->pattern);
    free(m->part);
    if (m->re_compiled) regfree(&m->re);
}

static void template_free(WMatchTemplate *t) {
    if (!t) return;
    free(t->id);
    free(t->name);
    free(t->description);
    for (size_t i = 0; i < t->matcher_count; i++) matcher_free(&t->matchers[i]);
    free(t->matchers);
    for (size_t i = 0; i < t->extractor_count; i++) {
        free(t->extractors[i].name);
        free(t->extractors[i].regex_pat);
        if (t->extractors[i].re_compiled) regfree(&t->extractors[i].re);
    }
    free(t->extractors);
    free(t);
}

static void response_free(Response *r) {
    free(r->url);
    free(r->body);
    free(r->raw);
}

static void match_free(Match *m) {
    free(m->template_id);
    free(m->template_name);
    free(m->matched_at);
    free(m->extracted);
}

void wmatch_engine_free(WMatchEngine *eng) {
    if (!eng) return;
    for (size_t i = 0; i < eng->template_count; i++) template_free(eng->templates[i]);
    free(eng->templates);
    for (size_t i = 0; i < eng->response_count; i++) response_free(&eng->responses[i]);
    free(eng->responses);
    for (size_t i = 0; i < eng->match_count; i++) match_free(&eng->matches[i]);
    free(eng->matches);
    free(eng);
}

size_t wmatch_engine_template_count(const WMatchEngine *eng) {
    return eng ? eng->template_count : 0;
}

size_t wmatch_engine_response_count(const WMatchEngine *eng) {
    return eng ? eng->response_count : 0;
}

/* ------------------------------------------------------------------ */
/* template construction from YAML                                     */
/* ------------------------------------------------------------------ */

static WMatchStatus parse_matcher_node(const YamlNode *mnode, Matcher *out) {
    memset(out, 0, sizeof(*out));
    const YamlNode *kind_node = yaml_map_get(mnode, "type");
    if (!kind_node) return WM_ERR_PARSE;
    const char *kind_str = yaml_scalar(kind_node);
    if (!kind_str) return WM_ERR_PARSE;

    const YamlNode *data = NULL;
    if (strcmp(kind_str, "status") == 0) {
        out->kind = M_STATUS;
        data = yaml_map_get(mnode, "status");
        if (!data) return WM_ERR_PARSE;
        const YamlNode *seq = data;
        if (seq->kind == YSEQ && seq->count > 0) {
            const char *sval = yaml_scalar(seq->children[0]);
            out->numeric = sval ? atol(sval) : 0;
        } else {
            const char *sval = yaml_scalar(data);
            out->numeric = sval ? atol(sval) : 0;
        }
    } else if (strcmp(kind_str, "word") == 0) {
        out->kind = M_WORD;
        data = yaml_map_get(mnode, "words");
        if (data && data->kind == YSEQ && data->count > 0) {
            out->pattern = wm_strdup(yaml_scalar(data->children[0]) ? yaml_scalar(data->children[0]) : "");
        } else {
            const char *s = yaml_scalar(data);
            out->pattern = wm_strdup(s ? s : "");
        }
    } else if (strcmp(kind_str, "regex") == 0) {
        out->kind = M_REGEX;
        data = yaml_map_get(mnode, "regex");
        if (data && data->kind == YSEQ && data->count > 0) {
            out->pattern = wm_strdup(yaml_scalar(data->children[0]) ? yaml_scalar(data->children[0]) : "");
        } else {
            const char *s = yaml_scalar(data);
            out->pattern = wm_strdup(s ? s : "");
        }
        if (regcomp(&out->re, out->pattern ? out->pattern : "", REG_EXTENDED | REG_NOSUB) != 0) {
            return WM_ERR_PARSE;
        }
        out->re_compiled = 1;
    } else if (strcmp(kind_str, "size") == 0) {
        out->kind = M_SIZE;
        data = yaml_map_get(mnode, "size");
        if (!data) return WM_ERR_PARSE;
        const YamlNode *seq = data;
        if (seq->kind == YSEQ && seq->count > 0) {
            const char *sval = yaml_scalar(seq->children[0]);
            out->numeric = sval ? atol(sval) : 0;
        } else {
            const char *sval = yaml_scalar(data);
            out->numeric = sval ? atol(sval) : 0;
        }
    } else {
        /* unsupported matcher type — ignore rather than fail */
        return WM_ERR_INVALID;
    }

    /* part field (default "all") */
    const YamlNode *part = yaml_map_get(mnode, "part");
    const char *part_str = part ? yaml_scalar(part) : "all";
    out->part = wm_strdup(part_str ? part_str : "all");
    out->part_is_all = (strcmp(out->part, "all") == 0 || strcmp(out->part, "body") == 0);
    return WM_OK;
}

static WMatchStatus parse_extractor_node(const YamlNode *enode, Extractor *out);

static void extractor_cleanup(Extractor *ex) {
    free(ex->name);
    free(ex->regex_pat);
    if (ex->re_compiled) regfree(&ex->re);
}

static WMatchStatus parse_extractor_node(const YamlNode *enode, Extractor *out) {
    memset(out, 0, sizeof(*out));
    const char *type = yaml_scalar(yaml_map_get(enode, "type"));
    if (!type || strcmp(type, "regex") != 0) return WM_ERR_INVALID;
    const char *name = yaml_scalar(yaml_map_get(enode, "name"));
    out->name = wm_strdup(name ? name : "extracted");
    const YamlNode *grp = yaml_map_get(enode, "regex");
    const char *pat = NULL;
    if (grp && grp->kind == YSEQ && grp->count > 0) {
        pat = yaml_scalar(grp->children[0]);
    } else {
        pat = yaml_scalar(grp);
    }
    out->regex_pat = wm_strdup(pat ? pat : "");
    if (regcomp(&out->re, out->regex_pat, REG_EXTENDED) != 0) {
        return WM_ERR_PARSE;
    }
    out->re_compiled = 1;
    return WM_OK;
}

static WMatchStatus build_template_from_yaml(const YamlNode *root, WMatchTemplate **out) {
    *out = NULL;
    if (!root || root->kind != YMAP) return WM_ERR_PARSE;

    /* The template document looks like:
     *   id: ...
     *   info:
     *     name: ...
     *     severity: ...
     *     description: ...
     *   matchers:
     *     - type: status
     *       status: [200]
     *   extractors: ...
     */
    const char *id = yaml_scalar(yaml_map_get(root, "id"));
    const YamlNode *info = yaml_map_get(root, "info");
    const char *name = info ? yaml_scalar(yaml_map_get(info, "name")) : NULL;
    const char *sev = info ? yaml_scalar(yaml_map_get(info, "severity")) : NULL;
    const char *desc = info ? yaml_scalar(yaml_map_get(info, "description")) : NULL;

    WMatchTemplate *t = wm_xmalloc(sizeof(*t));
    memset(t, 0, sizeof(*t));
    t->id = wm_strdup(id ? id : (name ? name : "unnamed"));
    t->name = wm_strdup(name ? name : t->id);
    t->description = wm_strdup(desc ? desc : "");
    t->severity = wmatch_severity_from_string(sev);

    const YamlNode *matchers = yaml_map_get(root, "matchers");
    if (matchers && matchers->kind == YSEQ) {
        t->matchers = wm_xmalloc(matchers->count * sizeof(Matcher));
        for (size_t i = 0; i < matchers->count; i++) {
            Matcher m;
            if (parse_matcher_node(matchers->children[i], &m) == WM_OK) {
                t->matchers[t->matcher_count++] = m;
            }
        }
    }
    const YamlNode *extractors = yaml_map_get(root, "extractors");
    if (extractors && extractors->kind == YSEQ) {
        t->extractors = wm_xmalloc(extractors->count * sizeof(Extractor));
        for (size_t i = 0; i < extractors->count; i++) {
            Extractor ex;
            if (parse_extractor_node(extractors->children[i], &ex) == WM_OK) {
                t->extractors[t->extractor_count++] = ex;
            } else {
                extractor_cleanup(&ex);
            }
        }
    }

    if (t->matcher_count == 0) {
        /* a template with no matchers matches nothing useful */
        template_free(t);
        return WM_ERR_PARSE;
    }
    *out = t;
    return WM_OK;
}

WMatchStatus wmatch_engine_add_template_yaml(WMatchEngine *eng, const char *yaml, size_t len) {
    if (!eng || !yaml) return WM_ERR_INVALID;
    char errbuf[128];
    YamlNode *root = yaml_parse(yaml, len, errbuf, sizeof(errbuf));
    if (!root) return WM_ERR_PARSE;

    /* The top-level may be a single template (has "id") or a bare map. */
    WMatchTemplate *t = NULL;
    WMatchStatus st = build_template_from_yaml(root, &t);
    yaml_free(root);
    if (st != WM_OK || !t) return st;

    if (eng->template_count == eng->template_cap) {
        eng->template_cap = eng->template_cap ? eng->template_cap * 2 : 8;
        eng->templates = wm_xrealloc(eng->templates, eng->template_cap * sizeof(WMatchTemplate *));
    }
    eng->templates[eng->template_count++] = t;
    return WM_OK;
}

/* Recursive helper for wmatch_engine_load_dir. Walks subdirectories too so a
 * templates tree organized by category (exposures/, cves/, ...) is loaded in
 * one call. `depth` guards against pathological symlinks. */
static int load_dir_recursive(WMatchEngine *eng, const char *dir, int depth) {
    if (depth > 8) return 0;
    DIR *d = opendir(dir);
    if (!d) return WM_ERR_IO;
    int loaded = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        const char *name = de->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        size_t nl = strlen(name);
        char path[4096];
        snprintf(path, sizeof(path), "%s/%s", dir, name);

        struct stat st;
        if (stat(path, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            int sub = load_dir_recursive(eng, path, depth + 1);
            if (sub > 0) loaded += sub;
            continue;
        }
        if (!S_ISREG(st.st_mode)) continue;
        if (nl < 5) continue;
        if (strcmp(name + nl - 5, ".yaml") != 0 && strcmp(name + nl - 4, ".yml") != 0) continue;
        FILE *f = fopen(path, "rb");
        if (!f) continue;
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (sz <= 0 || sz > (1 << 20)) { fclose(f); continue; }
        char *buf = wm_xmalloc((size_t)sz + 1);
        size_t rd = fread(buf, 1, (size_t)sz, f);
        fclose(f);
        buf[rd] = '\0';
        if (wmatch_engine_add_template_yaml(eng, buf, rd) == WM_OK) loaded++;
        free(buf);
    }
    closedir(d);
    return loaded;
}

int wmatch_engine_load_dir(WMatchEngine *eng, const char *dir) {
    if (!eng || !dir) return WM_ERR_INVALID;
    return load_dir_recursive(eng, dir, 0);
}

/* ------------------------------------------------------------------ */
/* response construction from JSON                                     */
/* ------------------------------------------------------------------ */

/* A very small JSON value extractor: given a key, returns a malloc'd copy of
 * its scalar value (string or number rendered as string). Does NOT support
 * nested objects beyond the top level; our responses are flat. */
static char *json_get_scalar(const char *json, size_t len, const char *key, size_t *out_len) {
    char needle[256];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    size_t nl = strlen(needle);
    for (size_t i = 0; i + nl < len; i++) {
        if (memcmp(json + i, needle, nl) == 0) {
            size_t j = i + nl;
            while (j < len && (json[j] == ' ' || json[j] == ':')) j++;
            if (j >= len) break;
            if (json[j] == '"') {
                /* string */
                size_t start = ++j;
                while (j < len && json[j] != '"') {
                    if (json[j] == '\\' && j + 1 < len) j++;
                    j++;
                }
                if (out_len) *out_len = j - start;
                return wm_strndup(json + start, j - start);
            } else {
                /* number / literal */
                size_t start = j;
                while (j < len && json[j] != ',' && json[j] != '}' && json[j] != '\n') j++;
                if (out_len) *out_len = j - start;
                return wm_strndup(json + start, j - start);
            }
        }
    }
    return NULL;
}

/* unescape a JSON string in place */
static void json_unescape(char *s) {
    if (!s) return;
    char *dst = s;
    char *src = s;
    while (*src) {
        if (*src == '\\' && src[1]) {
            src++;
            switch (*src) {
            case 'n': *dst++ = '\n'; break;
            case 't': *dst++ = '\t'; break;
            case 'r': *dst++ = '\r'; break;
            case '"': *dst++ = '"'; break;
            case '\\': *dst++ = '\\'; break;
            case '/': *dst++ = '/'; break;
            default: *dst++ = *src; break;
            }
            src++;
        } else {
            *dst++ = *src++;
        }
    }
    *dst = '\0';
}

WMatchStatus wmatch_engine_add_response_json(WMatchEngine *eng, const char *json, size_t len) {
    if (!eng || !json) return WM_ERR_INVALID;
    size_t url_len = 0, body_len = 0;
    char *url = json_get_scalar(json, len, "url", &url_len);
    char *status_s = json_get_scalar(json, len, "status_code", NULL);
    if (!status_s) status_s = json_get_scalar(json, len, "status", NULL);
    char *body = json_get_scalar(json, len, "body", &body_len);
    if (!body) {
        body = wm_strdup("");
        body_len = 0;
    } else {
        json_unescape(body);
        body_len = strlen(body);
    }
    if (url) json_unescape(url);

    if (eng->response_count == eng->response_cap) {
        eng->response_cap = eng->response_cap ? eng->response_cap * 2 : 16;
        eng->responses = wm_xrealloc(eng->responses, eng->response_cap * sizeof(Response));
    }
    Response *r = &eng->responses[eng->response_count++];
    r->url = url ? url : wm_strdup("");
    r->status = status_s ? (int)atol(status_s) : 0;
    r->body = body;
    r->body_len = body_len;
    r->raw = wm_strndup(json, len);
    free(status_s);
    return WM_OK;
}

/* ------------------------------------------------------------------ */
/* matching                                                            */
/* ------------------------------------------------------------------ */

static int matcher_test(const Matcher *m, const Response *r) {
    switch (m->kind) {
    case M_STATUS:
        return r->status == m->numeric;
    case M_SIZE:
        return (long)r->body_len == m->numeric;
    case M_WORD:
        if (m->part_is_all) {
            return strcasestr_simple(r->body, r->body_len, m->pattern) != NULL;
        }
        return 0;
    case M_REGEX:
        if (m->part_is_all && m->re_compiled) {
            return regexec(&m->re, r->body, 0, NULL, 0) == 0;
        }
        return 0;
    case M_BINARY:
        return 0;
    }
    return 0;
}

static char *run_extractors(const WMatchTemplate *t, const Response *r) {
    if (t->extractor_count == 0) return NULL;
    /* Concatenate all extractor outputs with ';'. */
    size_t cap = 64;
    size_t len = 0;
    char *out = wm_xmalloc(cap);
    out[0] = '\0';
    for (size_t i = 0; i < t->extractor_count; i++) {
        Extractor *ex = &t->extractors[i];
        if (!ex->re_compiled) continue;
        regmatch_t match;
        if (regexec(&ex->re, r->body, 1, &match, 0) == 0 && match.rm_so >= 0) {
            size_t ml = (size_t)(match.rm_eo - match.rm_so);
            if (len + ml + 2 > cap) {
                while (len + ml + 2 > cap) cap *= 2;
                out = wm_xrealloc(out, cap);
            }
            if (len > 0) out[len++] = ';';
            memcpy(out + len, r->body + match.rm_so, ml);
            len += ml;
            out[len] = '\0';
        }
    }
    if (len == 0) { free(out); return NULL; }
    return out;
}

static void record_match(WMatchEngine *eng, const WMatchTemplate *t, const Response *r, const char *extracted) {
    if (eng->match_count == eng->match_cap) {
        eng->match_cap = eng->match_cap ? eng->match_cap * 2 : 16;
        eng->matches = wm_xrealloc(eng->matches, eng->match_cap * sizeof(Match));
    }
    Match *m = &eng->matches[eng->match_count++];
    m->template_id = wm_strdup(t->id);
    m->template_name = wm_strdup(t->name);
    m->severity = t->severity;
    m->matched_at = wm_strdup(r->url);
    m->status = r->status;
    m->extracted = extracted ? wm_strdup(extracted) : NULL;
}

long wmatch_engine_run(WMatchEngine *eng) {
    if (!eng) return WM_ERR_INVALID;
    eng->match_count = 0;
    long total = 0;
    for (size_t ti = 0; ti < eng->template_count; ti++) {
        const WMatchTemplate *t = eng->templates[ti];
        for (size_t ri = 0; ri < eng->response_count; ri++) {
            const Response *r = &eng->responses[ri];
            int ok = 1;
            for (size_t mi = 0; mi < t->matcher_count; mi++) {
                if (!matcher_test(&t->matchers[mi], r)) { ok = 0; break; }
            }
            if (ok) {
                char *ex = run_extractors(t, r);
                record_match(eng, t, r, ex);
                free(ex);
                total++;
            }
        }
    }
    return total;
}

/* ------------------------------------------------------------------ */
/* JSON emission                                                       */
/* ------------------------------------------------------------------ */

/* JSON-escape a string into a growable buffer. */
static void emit_json_string(FILE *out, const char *s) {
    fputc('"', out);
    if (s) {
        for (const char *p = s; *p; p++) {
            unsigned char c = (unsigned char)*p;
            switch (c) {
            case '"': fputs("\\\"", out); break;
            case '\\': fputs("\\\\", out); break;
            case '\n': fputs("\\n", out); break;
            case '\r': fputs("\\r", out); break;
            case '\t': fputs("\\t", out); break;
            default:
                if (c < 0x20) fprintf(out, "\\u%04x", c);
                else fputc((char)c, out);
                break;
            }
        }
    }
    fputc('"', out);
}

WMatchStatus wmatch_engine_emit_json(const WMatchEngine *eng, FILE *out) {
    if (!eng || !out) return WM_ERR_INVALID;
    fprintf(out, "{\"tool\":\"wraith-match\",\"version\":\"%s\",\"templates\":%zu,\"responses\":%zu,\"matches\":[",
            WM_VERSION, eng->template_count, eng->response_count);
    for (size_t i = 0; i < eng->match_count; i++) {
        const Match *m = &eng->matches[i];
        if (i > 0) fputc(',', out);
        fputs("{", out);
        fputs("\"template_id\":", out); emit_json_string(out, m->template_id); fputs(",", out);
        fputs("\"name\":", out); emit_json_string(out, m->template_name); fputs(",", out);
        fputs("\"severity\":", out); emit_json_string(out, wmatch_severity_to_string(m->severity)); fputs(",", out);
        fputs("\"matched_at\":", out); emit_json_string(out, m->matched_at); fputs(",", out);
        fprintf(out, "\"status\":%d", m->status);
        if (m->extracted) {
            fputs(",\"extracted\":", out); emit_json_string(out, m->extracted);
        }
        fputs("}", out);
    }
    fputs("]}\n", out);
    return WM_OK;
}
