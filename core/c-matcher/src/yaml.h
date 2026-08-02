/*
 * yaml.h — a deliberately small YAML subset parser.
 *
 * WRAITH templates use a very restricted YAML: 2-space indentation, scalars,
 * lists ("- item"), and simple mappings ("key: value"). Quoted strings,
 * anchors, flow style and multi-document streams are NOT supported. This keeps
 * the parser tiny (single .c file, no external deps) and robust against the
 * specific input we generate.
 *
 * The parser produces a tree of YamlNode values that the matcher walks to
 * build its template structures.
 */
#ifndef WRAITH_YAML_H
#define WRAITH_YAML_H

#include <stddef.h>

typedef enum {
    YMAP,   /* mapping:  key -> child */
    YSEQ,   /* sequence: ordered children */
    YSCALAR /* leaf: string value */
} YamlKind;

typedef struct YamlNode {
    YamlKind kind;
    /* For YSCALAR: the value (NUL-terminated, owned by the node). */
    char *scalar;
    /* For YMAP / YSEQ: number of children. */
    size_t count;
    /* For YMAP: keys[i] -> children[i]. keys are owned strings. */
    /* For YSEQ: keys is NULL, children is the ordered list. */
    char **keys;
    struct YamlNode **children;
} YamlNode;

/* Parse a YAML document into a tree. Returns NULL on parse error.
 * On success the caller owns the tree and must free it with yaml_free. */
YamlNode *yaml_parse(const char *src, size_t len, char *errbuf, size_t errlen);

/* Recursively free a tree. NULL is a no-op. */
void yaml_free(YamlNode *node);

/* Lookup helpers (return NULL if not found / kind mismatch). */
const YamlNode *yaml_map_get(const YamlNode *map, const char *key);
const char *yaml_scalar(const YamlNode *node); /* returns node->scalar or NULL */

/* Debug: dump the tree to stderr with indentation. */
void yaml_dump(const YamlNode *node, int depth);

#endif /* WRAITH_YAML_H */
