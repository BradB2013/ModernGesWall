package history

import (
	"reflect"
	"testing"
)

func TestGroup(t *testing.T) {
	lines := []string{
		`2026-12-29 10:00:00  "a.exe" (pid 1) BLOCKED access to "C:\\x" (File)`,
		`2026-12-29 10:00:01  "b.exe" (pid 2) BLOCKED connection "10.0.0.1:80 (TCP)" (Network)`,
		`2026-12-29 10:00:02  "a.exe" (pid 3) BLOCKED access to "C:\\x" (File)` + "\r",
	}
	got := Group(lines, "", 10)
	want := []string{`2x  2026-12-29 10:00:02  "a.exe" (pid 3) BLOCKED access to "C:\\x" (File)`, lines[1]}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	if got := Group(lines, "(Network)", 10); !reflect.DeepEqual(got, lines[1:2]) {
		t.Fatalf("%q", got)
	}
}
