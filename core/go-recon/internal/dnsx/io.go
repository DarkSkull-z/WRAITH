package dnsx

// io.go isolates the tiny os.ReadFile indirection so the wire-format parsing
// helpers stay pure-function-friendly for unit tests.

import "os"

// osReadFile is a var so tests can swap it out.
var osReadFile = func(name string) ([]byte, error) { return os.ReadFile(name) }
