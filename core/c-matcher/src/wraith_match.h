/*
 * wraith_match.h — public API of the WRAITH template-matching engine.
 *
 * The matcher takes a list of detection templates (a simplified Nuclei-like
 * YAML) and a set of HTTP responses (JSON over stdin or files), and emits the
 * matched findings as a single JSON document on stdout.
 *
 * This is a *high-level* detection engine: it operates on already-fetched
 * HTTP responses and applies matchers (status / word / regex / size). It does
 * NOT perform any exploitation or packet crafting.
 */
#ifndef WRAITH_MATCH_H
#define WRAITH_MATCH_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque types */
typedef struct WMatchEngine WMatchEngine;
typedef struct WMatchTemplate WMatchTemplate;
typedef struct WMatchResponse WMatchResponse;

/* Severity levels mirror the orchestrator's confidence pipeline. */
typedef enum {
    WM_INFO = 0,
    WM_LOW = 1,
    WM_MEDIUM = 2,
    WM_HIGH = 3,
    WM_CRITICAL = 4
} WMatchSeverity;

/* Result codes */
typedef enum {
    WM_OK = 0,
    WM_ERR_NOMEM = -1,
    WM_ERR_PARSE = -2,
    WM_ERR_IO = -3,
    WM_ERR_INVALID = -4
} WMatchStatus;

/* ---------- Engine lifecycle ---------- */

/* Create a new empty engine. Returns NULL on OOM. */
WMatchEngine *wmatch_engine_new(void);

/* Free an engine and all its templates / responses. NULL is a no-op. */
void wmatch_engine_free(WMatchEngine *eng);

/* ---------- Template loading ---------- */

/* Parse one YAML template document and add it to the engine.
 * Returns WM_OK on success, WM_ERR_PARSE on malformed YAML. */
WMatchStatus wmatch_engine_add_template_yaml(WMatchEngine *eng, const char *yaml, size_t len);

/* Load every .yaml / .yml file under `dir` (one directory deep) into the
 * engine. Returns the number of templates loaded or a negative status. */
int wmatch_engine_load_dir(WMatchEngine *eng, const char *dir);

/* Returns the number of templates currently loaded. */
size_t wmatch_engine_template_count(const WMatchEngine *eng);

/* ---------- Response loading ---------- */

/* Parse one JSON response (Nuclei-style: {url, status_code, body, headers})
 * and add it to the engine. Returns WM_OK on success. */
WMatchStatus wmatch_engine_add_response_json(WMatchEngine *eng, const char *json, size_t len);

/* Returns the number of responses currently loaded. */
size_t wmatch_engine_response_count(const WMatchEngine *eng);

/* ---------- Matching ---------- */

/* Run every template against every response. Returns the number of matches
 * found, or a negative status on error. Matches are stored internally and
 * emitted via wmatch_engine_emit_json(). */
long wmatch_engine_run(WMatchEngine *eng);

/* Emit the collected matches as a single JSON document to `out`.
 * The document has the shape: {"tool":"wraith-match","matches":[...]}. */
WMatchStatus wmatch_engine_emit_json(const WMatchEngine *eng, FILE *out);

/* ---------- Utilities ---------- */

/* Convert a severity string ("info","low",...) to the enum. */
WMatchSeverity wmatch_severity_from_string(const char *s);

/* Convert the enum to a lowercase string. */
const char *wmatch_severity_to_string(WMatchSeverity sev);

/* Library version string. */
const char *wmatch_version(void);

#ifdef __cplusplus
}
#endif

#endif /* WRAITH_MATCH_H */
