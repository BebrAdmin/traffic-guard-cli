package main

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/dotX12/traffic-guard/internal/service"
)

func TestCompactSummaryWithoutANSI(t *testing.T) {
	var out bytes.Buffer
	c := console{out: &out}
	c.mainSummary(service.Status{
		Protection: "Partial", Autostart: "Enabled", Logging: "Disabled",
		IPv4: service.FamilyStatus{Entries: "2931"}, IPv6: service.FamilyStatus{Entries: "Unavailable"},
		Timer:      map[string]string{"LoadState": "loaded", "ActiveState": "active"},
		Aggregator: map[string]string{"LoadState": "loaded", "Result": "success", "ExecMainExitTimestamp": "timestamp-not-for-menu"},
	})
	rendered := out.String()
	for _, expected := range []string{"TrafficGuard", "2931", "Partial", "Enabled", "Healthy"} {
		if !strings.Contains(rendered, expected) {
			t.Errorf("missing %q", expected)
		}
	}
	if strings.Contains(rendered, "\x1b") || strings.Contains(rendered, "timestamp-not-for-menu") {
		t.Fatal(rendered)
	}
}

func TestMenuInvalidChoiceAndEOF(t *testing.T) {
	var out bytes.Buffer
	c := console{out: &out, in: bufio.NewReader(strings.NewReader("wrong\n8\n0\n"))}
	n, err := c.pick([]choice{{label: "Keep logs"}}, "Back")
	if err != nil || n != 0 || strings.Count(out.String(), "Choose a listed number") != 2 {
		t.Fatalf("%d %v %s", n, err, out.String())
	}
	if _, err = c.pick(nil, "Back"); err != io.EOF {
		t.Fatal(err)
	}
}
