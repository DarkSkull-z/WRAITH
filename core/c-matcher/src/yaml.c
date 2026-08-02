/*
 * yaml.c — minimal YAML subset parser (see yaml.h for scope).
 *
 * Implementation strategy: we split the input into logical lines, classify
 * each by its indentation, and build the tree with a simple recursive-descent
 * parser keyed on indent levels. Blank lines and `#` comments are skipped.
 */

#include "yaml.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ------------------------------------------------------------------ */
/* allocator helpers                                                   */
/* ------------------------------------------------------------------ */

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) {
        fprintf(stderr, "wraith-match: out of memory (%zu bytes)\n", n);
        abort();
    }
    return p;
}

static void *xrealloc(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    if (!q) {
        fprintf(stderr, "wraith-match: out of memory realloc (%zu bytes)\n", n);
        abort();
    }
    return q;
}

static char *xstrndup(const char *s, size_t n) {
    char *p = xmalloc(n + 1);
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static char *xstrdup(const char *s) {
    size_t n = strlen(s);
    return xstrndup(s, n);
}

/* ------------------------------------------------------------------ */
/* node constructors                                                   */
/* ------------------------------------------------------------------ */

static YamlNode *node_new(YamlKind kind) {
    YamlNode *n = xmalloc(sizeof(*n));
    n->kind = kind;
    n->scalar = NULL;
    n->count = 0;
    n->keys = NULL;
    n->children = NULL;
    return n;
}

static void node_append_child(YamlNode *parent, YamlNode *child) {
    parent->children = xrealloc(parent->children, (parent->count + 1) * sizeof(YamlNode *));
    parent->children[parent->count++] = child;
}

static void map_set(YamlNode *map, const char *key, YamlNode *value) {
    map->keys = xrealloc(map->keys, (map->count + 1) * sizeof(char *));
    map->keys[map->count] = xstrdup(key);
    node_append_child(map, value);
}

/* ------------------------------------------------------------------ */
/* line tokenizer                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *text;   /* start of the trimmed line content (no leading spaces) */
    size_t len;         /* length of text */
    int indent;         /* number of leading spaces */
} Line;

/* Strip trailing newline / CR and trailing spaces in place. */
static void rtrim(char *s, size_t *len) {
    while (*len > 0) {
        char c = s[*len - 1];
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t') {
            s[--(*len)] = '\0';
        } else {
            break;
        }
    }
}

/* Split the source into logical lines. Returns a malloc'd array; *count set. */
static Line *split_lines(const char *src, size_t len, size_t *count) {
    size_t cap = 64;
    Line *lines = xmalloc(cap * sizeof(Line));
    size_t n = 0;
    size_t i = 0;
    while (i < len) {
        /* find end of line */
        size_t start = i;
        while (i < len && src[i] != '\n') i++;
        size_t line_len = i - start;
        if (i < len) i++; /* consume \n */

        /* work on a mutable copy */
        char *buf = xstrndup(src + start, line_len);
        size_t blen = line_len;
        rtrim(buf, &blen);

        /* compute indent */
        size_t j = 0;
        while (j < blen && buf[j] == ' ') j++;
        const char *content = buf + j;
        size_t content_len = blen - j;

        /* skip blank lines and full-line comments */
        int is_blank = (content_len == 0);
        int is_comment = (content_len > 0 && content[0] == '#');
        if (!is_blank && !is_comment) {
            if (n == cap) {
                cap *= 2;
                lines = xrealloc(lines, cap * sizeof(Line));
            }
            /* the Line.text points into a per-line owned buffer; we leak it
             * into a long-lived copy because the parser may keep references
             * during construction (all freed at the very end via a scratch
             * arena). For simplicity here we strdup again into the line. */
            lines[n].text = xstrndup(content, content_len);
            lines[n].len = content_len;
            lines[n].indent = (int)j;
            n++;
        }
        free(buf);
    }
    *count = n;
    return lines;
}

static void free_lines(Line *lines, size_t count) {
    for (size_t i = 0; i < count; i++) free((void *)lines[i].text);
    free(lines);
}

/* ------------------------------------------------------------------ */
/* recursive parser                                                    */
/* ------------------------------------------------------------------ */

/* Forward declarations. */
static YamlNode *parse_block(Line *lines, size_t count, size_t *idx, int parent_indent);

/* Parse a scalar value: strip surrounding quotes if present. */
static char *parse_scalar_value(const char *s, size_t len) {
    if (len >= 2) {
        if ((s[0] == '"' && s[len - 1] == '"') || (s[0] == '\'' && s[len - 1] == '\'')) {
            return xstrndup(s + 1, len - 2);
        }
    }
    return xstrndup(s, len);
}

/* Parse a flow-style sequence "[a, b, c]" into a YSEQ node. The caller has
 * already verified that s[0] == '[' and s[len-1] == ']'. */
static YamlNode *parse_flow_seq(const char *s, size_t len) {
    YamlNode *seq = node_new(YSEQ);
    /* skip the brackets */
    size_t i = 1;
    size_t end = len - 1;
    while (i < end) {
        while (i < end && (s[i] == ' ' || s[i] == ',')) i++;
        if (i >= end) break;
        size_t start = i;
        /* scalars only; stop at comma or end */
        while (i < end && s[i] != ',') i++;
        size_t item_len = i - start;
        /* trim trailing spaces */
        while (item_len > 0 && (s[start + item_len - 1] == ' ')) item_len--;
        YamlNode *leaf = node_new(YSCALAR);
        leaf->scalar = parse_scalar_value(s + start, item_len);
        node_append_child(seq, leaf);
    }
    return seq;
}

/* If a value string is a flow-style sequence "[...]", parse it as a YSEQ;
 * otherwise treat as a scalar. Returns a new node (caller owns it). */
static YamlNode *parse_value_node(const char *val, size_t val_len) {
    if (val_len >= 2 && val[0] == '[' && val[val_len - 1] == ']') {
        return parse_flow_seq(val, val_len);
    }
    YamlNode *leaf = node_new(YSCALAR);
    leaf->scalar = parse_scalar_value(val, val_len);
    return leaf;
}

/* Check whether a line content begins a sequence entry ("- "). Returns the
 * offset of the payload within the content if so, or 0 otherwise. */
static size_t seq_payload_offset(const char *s, size_t len) {
    if (len < 1) return 0;
    if (s[0] != '-') return 0;
    if (len == 1) return 1; /* "-" alone, payload is empty (will recurse) */
    if (s[1] == ' ') return 2;
    return 0;
}

/* Find the first ':' that is a valid YAML mapping separator (followed by space
 * or end-of-line) within [s, s+len). Returns pointer to the colon or NULL. */
static const char *find_map_colon(const char *s, size_t len) {
    for (size_t k = 0; k < len; k++) {
        if (s[k] == ':') {
            if (k + 1 == len || s[k + 1] == ' ') return &s[k];
        }
    }
    return NULL;
}

static YamlNode *parse_block(Line *lines, size_t count, size_t *idx, int parent_indent) {
    if (*idx >= count) return NULL;
    Line *first = &lines[*idx];
    if (first->indent <= parent_indent) return NULL;
    int my_indent = first->indent;

    /* Decide block kind by the first line. */
    size_t seq_off = seq_payload_offset(first->text, first->len);
    if (seq_off > 0) {
        /* sequence */
        YamlNode *seq = node_new(YSEQ);
        while (*idx < count) {
            Line *cur = &lines[*idx];
            if (cur->indent != my_indent) break;
            size_t off = seq_payload_offset(cur->text, cur->len);
            if (off == 0) break;
            const char *rest = cur->text + off;
            size_t rest_len = cur->len - off;
            while (rest_len > 0 && rest[0] == ' ') { rest++; rest_len--; }

            /* content_indent = column where content starts after "- " */
            int content_indent = cur->indent + (int)off;
            /* adjust for trimmed leading spaces */
            int trimmed = (int)(cur->len - off - rest_len);
            content_indent += trimmed;

            const char *colon = find_map_colon(rest, rest_len);
            if (rest_len == 0) {
                /* "- " alone: nested block under the dash */
                (*idx)++;
                YamlNode *child = parse_block(lines, count, idx, my_indent);
                if (child) node_append_child(seq, child);
            } else if (colon) {
                /* "- key: value" → start a mapping child */
                YamlNode *item_map = node_new(YMAP);
                size_t key_len = (size_t)(colon - rest);
                char *key = parse_scalar_value(rest, key_len);
                const char *val = colon + 1;
                size_t val_len = rest_len - key_len - 1;
                while (val_len > 0 && val[0] == ' ') { val++; val_len--; }
                if (val_len == 0) {
                    (*idx)++;
                    YamlNode *child = parse_block(lines, count, idx, content_indent);
                    if (!child) child = node_new(YSCALAR);
                    map_set(item_map, key, child);
                } else {
                    map_set(item_map, key, parse_value_node(val, val_len));
                    (*idx)++;
                }
                free(key);
                /* process additional keys at the same content_indent */
                while (*idx < count) {
                    Line *next = &lines[*idx];
                    if (next->indent != content_indent) break;
                    size_t noff = seq_payload_offset(next->text, next->len);
                    if (noff > 0) break; /* next sequence item */
                    const char *ncolon = find_map_colon(next->text, next->len);
                    if (!ncolon) break;
                    size_t nkey_len = (size_t)(ncolon - next->text);
                    char *nkey = parse_scalar_value(next->text, nkey_len);
                    const char *nval = ncolon + 1;
                    size_t nval_len = next->len - nkey_len - 1;
                    while (nval_len > 0 && nval[0] == ' ') { nval++; nval_len--; }
                    if (nval_len == 0) {
                        (*idx)++;
                        YamlNode *child = parse_block(lines, count, idx, content_indent);
                        if (!child) child = node_new(YSCALAR);
                        map_set(item_map, nkey, child);
                    } else {
                        map_set(item_map, nkey, parse_value_node(nval, nval_len));
                        (*idx)++;
                    }
                    free(nkey);
                }
                node_append_child(seq, item_map);
            } else {
                /* plain scalar item */
                YamlNode *leaf = parse_value_node(rest, rest_len);
                node_append_child(seq, leaf);
                (*idx)++;
            }
        }
        return seq;
    }

    /* otherwise: mapping */
    YamlNode *map = node_new(YMAP);
    while (*idx < count) {
        Line *cur = &lines[*idx];
        if (cur->indent != my_indent) break;
        const char *colon = find_map_colon(cur->text, cur->len);
        if (!colon) {
            map_set(map, parse_scalar_value(cur->text, cur->len), node_new(YSCALAR));
            (*idx)++;
            continue;
        }
        size_t key_len = (size_t)(colon - cur->text);
        char *key = parse_scalar_value(cur->text, key_len);
        const char *val = colon + 1;
        size_t val_len = cur->len - key_len - 1;
        while (val_len > 0 && val[0] == ' ') { val++; val_len--; }

        if (val_len == 0) {
            (*idx)++;
            YamlNode *child = parse_block(lines, count, idx, my_indent);
            if (!child) child = node_new(YSCALAR);
            map_set(map, key, child);
            free(key);
        } else {
            map_set(map, key, parse_value_node(val, val_len));
            free(key);
            (*idx)++;
        }
    }
    return map;
}

YamlNode *yaml_parse(const char *src, size_t len, char *errbuf, size_t errlen) {
    if (errbuf && errlen) errbuf[0] = '\0';
    if (!src || len == 0) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "empty input");
        return NULL;
    }
    size_t count = 0;
    Line *lines = split_lines(src, len, &count);
    if (count == 0) {
        free_lines(lines, count);
        return NULL;
    }
    size_t idx = 0;
    YamlNode *root = parse_block(lines, count, &idx, -1);
    free_lines(lines, count);
    if (!root) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "parse failed");
    }
    return root;
}

void yaml_free(YamlNode *node) {
    if (!node) return;
    if (node->kind == YSCALAR) {
        free(node->scalar);
    } else {
        for (size_t i = 0; i < node->count; i++) {
            yaml_free(node->children[i]);
            if (node->keys) free(node->keys[i]);
        }
        free(node->children);
        free(node->keys);
    }
    free(node);
}

const YamlNode *yaml_map_get(const YamlNode *map, const char *key) {
    if (!map || map->kind != YMAP) return NULL;
    for (size_t i = 0; i < map->count; i++) {
        if (map->keys && map->keys[i] && strcmp(map->keys[i], key) == 0) {
            return map->children[i];
        }
    }
    return NULL;
}

const char *yaml_scalar(const YamlNode *node) {
    if (!node || node->kind != YSCALAR) return NULL;
    return node->scalar;
}

void yaml_dump(const YamlNode *node, int depth) {
    if (!node) return;
    for (int i = 0; i < depth; i++) fputs("  ", stderr);
    switch (node->kind) {
    case YSCALAR:
        fprintf(stderr, "scalar: '%s'\n", node->scalar ? node->scalar : "");
        break;
    case YSEQ:
        fprintf(stderr, "seq(%zu):\n", node->count);
        for (size_t i = 0; i < node->count; i++) yaml_dump(node->children[i], depth + 1);
        break;
    case YMAP:
        fprintf(stderr, "map(%zu):\n", node->count);
        for (size_t i = 0; i < node->count; i++) {
            for (int j = 0; j < depth + 1; j++) fputs("  ", stderr);
            fprintf(stderr, "key: '%s'\n", node->keys[i] ? node->keys[i] : "");
            yaml_dump(node->children[i], depth + 2);
        }
        break;
    }
}
