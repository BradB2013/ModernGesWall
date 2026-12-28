package policy

import (
	"strings"
	"testing"
)

func TestTrustRulesRoundTripAndManaged(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	p := Parse("level listed\nnet all\ntrust-publisher Contoso Ltd\nhash never " + sum + " 10 my tool.exe\nhash never short 10 x\nask off\n")
	again := Parse(p.String())
	if len(again.Publishers) != 1 || again.Publishers[0] != "Contoso Ltd" || len(again.Hashes) != 1 ||
		again.Hashes[0].Name != "my tool.exe" || !again.NoAsk {
		t.Fatalf("round trip: %+v", again)
	}
	two, zero := uint32(2), uint32(0)
	got := Managed{Level: &two, Popups: &zero, Rules: []string{`secret C:\x`, "level manual", "app always y"}}.Overlay(p)
	if got.Level != "all" || got.Net != "all" || !got.Quiet || len(got.Global) != 1 || len(got.Apps) != 0 {
		t.Fatalf("overlay: %+v", got)
	}
	if p.Level != "listed" || len(p.Global) != 0 {
		t.Fatal("overlay changed the user's own policy")
	}
}
