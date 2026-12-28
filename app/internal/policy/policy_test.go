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
