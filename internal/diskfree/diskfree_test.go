package diskfree

import "testing"

func TestSpace(t *testing.T) {
	a, tot, err := Space(t.TempDir())
	if err != nil || tot == 0 || a > tot {
		t.Fatalf("%d %d %v", a, tot, err)
	}
}
