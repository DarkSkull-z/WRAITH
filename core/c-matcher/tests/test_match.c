/*
 * test_match.c — minimal unit tests for the WRAITH matcher engine.
 *
 * No external test framework; each test asserts and returns 0 on success,
 * non-zero on failure. main() runs them all and prints a summary.
 *
 * Compiled with -DWM_TEST_MAIN so it includes the engine .c files directly
 * (see the Makefile target). This avoids the need to link against the .so in
 * the test build and keeps the test binary self-contained.
 */

#include "../src/wraith_match.h"
#include "../src/yaml.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg)                                              \
    do {                                                              \
        checks++;                                                     \
        if (!(cond)) {                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, msg); \
            failures++;                                               \
        }                                                             \
    } while (0)

/* ---- YAML parser tests ---- */

static int test_yaml_scalar(void) {
    const char *src = "id: x\nname: hello\n";
    YamlNode *n = yaml_parse(src, strlen(src), NULL, 0);
    CHECK(n != NULL, "parse returned NULL");
    if (!n) return 1;
    CHECK(n->kind == YMAP, "root is not a map");
    const YamlNode *name = yaml_map_get(n, "name");
    CHECK(name != NULL, "no 'name' key");
    CHECK(yaml_scalar(name) != NULL && strcmp(yaml_scalar(name), "hello") == 0,
          "name scalar mismatch");
    yaml_free(n);
    return 0;
}

static int test_yaml_nested(void) {
    const char *src =
        "id: t1\n"
        "info:\n"
        "  name: Example\n"
        "  severity: high\n";
    YamlNode *n = yaml_parse(src, strlen(src), NULL, 0);
    CHECK(n != NULL, "parse nested NULL");
    if (!n) return 1;
    const YamlNode *info = yaml_map_get(n, "info");
    CHECK(info != NULL && info->kind == YMAP, "info not a map");
    const YamlNode *sev = info ? yaml_map_get(info, "severity") : NULL;
    CHECK(sev != NULL && yaml_scalar(sev) != NULL && strcmp(yaml_scalar(sev), "high") == 0,
          "nested severity mismatch");
    yaml_free(n);
    return 0;
}

static int test_yaml_sequence(void) {
    const char *src =
        "matchers:\n"
        "  - type: status\n"
        "    status: 200\n"
        "  - type: word\n"
        "    words: admin\n";
    YamlNode *n = yaml_parse(src, strlen(src), NULL, 0);
    CHECK(n != NULL, "parse seq NULL");
    if (!n) return 1;
    const YamlNode *m = yaml_map_get(n, "matchers");
    CHECK(m != NULL && m->kind == YSEQ, "matchers not a seq");
    CHECK(m && m->count == 2, "expected 2 matchers");
    yaml_free(n);
    return 0;
}

/* ---- Matcher engine tests ---- */

static int test_engine_status_match(void) {
    WMatchEngine *eng = wmatch_engine_new();
    CHECK(eng != NULL, "engine_new NULL");
    const char *tpl =
        "id: status-only\n"
        "info:\n"
        "  name: Status 200\n"
        "  severity: info\n"
        "matchers:\n"
        "  - type: status\n"
        "    status: 200\n";
    CHECK(wmatch_engine_add_template_yaml(eng, tpl, strlen(tpl)) == WM_OK, "add template failed");
    CHECK(wmatch_engine_template_count(eng) == 1, "template count != 1");

    const char *resp200 = "{\"url\":\"http://x/\",\"status_code\":200,\"body\":\"hello\"}";
    const char *resp404 = "{\"url\":\"http://x/missing\",\"status_code\":404,\"body\":\"nope\"}";
    CHECK(wmatch_engine_add_response_json(eng, resp200, strlen(resp200)) == WM_OK, "add resp 200");
    CHECK(wmatch_engine_add_response_json(eng, resp404, strlen(resp404)) == WM_OK, "add resp 404");
    CHECK(wmatch_engine_response_count(eng) == 2, "response count != 2");

    long matches = wmatch_engine_run(eng);
    CHECK(matches == 1, "expected exactly 1 match");

    /* emit to a temp file and sanity check the output contains the URL */
    FILE *f = tmpfile();
    CHECK(f != NULL, "tmpfile NULL");
    wmatch_engine_emit_json(eng, f);
    rewind(f);
    char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);
    CHECK(strstr(buf, "\"tool\":\"wraith-match\"") != NULL, "missing tool field");
    CHECK(strstr(buf, "http://x/") != NULL, "matched URL not in output");

    wmatch_engine_free(eng);
    return 0;
}

static int test_engine_word_match(void) {
    WMatchEngine *eng = wmatch_engine_new();
    const char *tpl =
        "id: git-exposed\n"
        "info:\n"
        "  name: .git config exposed\n"
        "  severity: high\n"
        "matchers:\n"
        "  - type: status\n"
        "    status: 200\n"
        "  - type: word\n"
        "    words: '[core]'\n";
    CHECK(wmatch_engine_add_template_yaml(eng, tpl, strlen(tpl)) == WM_OK, "tpl add");
    const char *resp = "{\"url\":\"http://x/.git/config\",\"status_code\":200,\"body\":\"[core]\\nrepositoryformatversion = 0\\n\"}";
    CHECK(wmatch_engine_add_response_json(eng, resp, strlen(resp)) == WM_OK, "resp add");
    long matches = wmatch_engine_run(eng);
    CHECK(matches == 1, "word matcher should match");
    wmatch_engine_free(eng);
    return 0;
}

static int test_engine_word_no_match(void) {
    WMatchEngine *eng = wmatch_engine_new();
    const char *tpl =
        "id: git-exposed\n"
        "info:\n"
        "  name: .git config exposed\n"
        "  severity: high\n"
        "matchers:\n"
        "  - type: status\n"
        "    status: 200\n"
        "  - type: word\n"
        "    words: '[core]'\n";
    wmatch_engine_add_template_yaml(eng, tpl, strlen(tpl));
    const char *resp = "{\"url\":\"http://x/.git/config\",\"status_code\":200,\"body\":\"not a git config\\n\"}";
    wmatch_engine_add_response_json(eng, resp, strlen(resp));
    long matches = wmatch_engine_run(eng);
    CHECK(matches == 0, "word matcher should NOT match");
    wmatch_engine_free(eng);
    return 0;
}

static int test_severity_strings(void) {
    CHECK(wmatch_severity_from_string("critical") == WM_CRITICAL, "critical");
    CHECK(wmatch_severity_from_string("high") == WM_HIGH, "high");
    CHECK(wmatch_severity_from_string("medium") == WM_MEDIUM, "medium");
    CHECK(wmatch_severity_from_string("low") == WM_LOW, "low");
    CHECK(wmatch_severity_from_string("info") == WM_INFO, "info");
    CHECK(strcmp(wmatch_severity_to_string(WM_HIGH), "high") == 0, "to_string high");
    return 0;
}

/* When compiled as -DWM_TEST_MAIN, the engine sources are linked in via the
 * Makefile; we just need main() to run the tests. */
#ifdef WM_TEST_MAIN
int main(void) {
    struct { const char *name; int (*fn)(void); } tests[] = {
        {"yaml_scalar",       test_yaml_scalar},
        {"yaml_nested",       test_yaml_nested},
        {"yaml_sequence",     test_yaml_sequence},
        {"engine_status",     test_engine_status_match},
        {"engine_word_match", test_engine_word_match},
        {"engine_word_nomatch", test_engine_word_no_match},
        {"severity_strings",  test_severity_strings},
    };
    int n = (int)(sizeof(tests) / sizeof(tests[0]));
    for (int i = 0; i < n; i++) {
        int r = tests[i].fn();
        printf("%-22s %s\n", tests[i].name, r == 0 ? "OK" : "FAIL");
    }
    printf("\n%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
#endif
