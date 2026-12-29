package policy

import (
	"reflect"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	p := Parse("\ufeff# c\r\nnet none\r\nwindows allow\r\nwritable C:\\a b\r\nisolate C:\\x.exe\r\n" +
		"popups off\r\nuntrusted-origins on\r\ntrust-microsoft on\r\napp never C:\\y.exe\r\nnet all\r\nui allow\r\nsecret D:\\s\r\nend\r\nreg-secret HKCU\\Z\r\n")
	if p.Net != "none" || p.Windows || !p.Clipboard || p.Redirect || len(p.Global) != 2 || len(p.Apps) != 2 {
		t.Fatalf("%+v", p)
	}
	if p.Apps[0].Net != "all" || len(p.Apps[0].Rules) != 1 || p.Apps[1].Mode != "always" {
		t.Fatalf("%+v", p.Apps)
	}
	if !p.Exempt(`c:\y.exe`) || p.Exempt(`C:\x.exe`) {
		t.Fatal("exempt")
	}
	if q := Parse(p.String()); !reflect.DeepEqual(p, q) {
		t.Fatalf("round trip\n%+v\n%+v", p, q)
	}
}

func TestLibraryAndExtraSettings(t *testing.T) {
	p := Parse("")
	if p.LowIntegrity || p.IsolateOnOpen || p.NoCopyMarks || len(p.Apps) != 0 {
		t.Fatalf("wrong defaults: %+v", p)
	}
	p.LowIntegrity, p.IsolateOnOpen, p.NoCopyMarks = true, true, true
	for _, preset := range Library {
		p.Import(preset, `C:\Program Files\`+preset.Name+`.exe`)
		p.Import(preset, `C:\Program Files\`+preset.Name+`.exe`)
	}
	q := Parse(p.String())
	if !q.LowIntegrity || !q.IsolateOnOpen || !q.NoCopyMarks || len(q.Apps) != len(Library) {
		t.Fatalf("settings or entries lost: %+v", q)
	}
	for i, a := range q.Apps {
		if len(a.Rules) != len(Library[i].Rules) || a.Mode != "always" {
			t.Fatalf("%s: %+v", a.Path, a)
		}
	}
}
