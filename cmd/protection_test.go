package main

import "testing"

func TestPresetSources(t *testing.T) {
	for _, name := range []string{"antiscanner", "government", "comprehensive"} {
		p, err := selectProfile(name, nil, true)
		if err != nil || identify(p.URLs) != name || !p.Logging {
			t.Fatalf("%s: %+v %v", name, p, err)
		}
	}
	if _, err := selectProfile("custom", nil, false); err == nil {
		t.Fatal("empty custom preset accepted")
	}
	if _, err := selectProfile("antiscanner", []string{"other"}, false); err == nil {
		t.Fatal("built-in silently accepted custom URLs")
	}
}
