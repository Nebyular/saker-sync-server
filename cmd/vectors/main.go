// Command vectors writes the Saker Sync v1 test vectors for clients to
// docs/sync/test-vectors.json (run from the repository root: go run ./cmd/vectors).
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Nebyular/saker-sync-server/internal/vectors"
)

func main() {
	out := flag.String("o", "docs/sync/test-vectors.json", "output file")
	flag.Parse()
	f, err := vectors.Generate()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, f.JSON(), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("wrote", *out)
}
