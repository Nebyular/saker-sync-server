// Command vectors writes the Saker Sync test vectors for clients to
// docs/sync/test-vectors.json and docs/sync/test-vectors-v2.json (run from the repository root: go run ./cmd/vectors).
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Nebyular/saker-sync-server/internal/vectors"
)

func main() {
	out := flag.String("o", "docs/sync/test-vectors.json", "version 1 output file")
	out2 := flag.String("o2", "docs/sync/test-vectors-v2.json", "version 2 output file")
	flag.Parse()
	f, err := vectors.Generate()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	f2, err := vectors.GenerateV2()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, o := range []struct {
		path string
		data []byte
	}{{*out, f.JSON()}, {*out2, f2.JSON()}} {
		if err := os.WriteFile(o.path, o.data, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("wrote", o.path)
	}
}
