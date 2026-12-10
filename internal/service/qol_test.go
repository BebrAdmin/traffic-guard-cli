package service

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

func TestStrictDownload(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good":
			fmtText(w, "192.0.2.5/24\n192.0.2.0/24 # duplicate\n2001:db8::1\n")
		case "/bad":
			fmtText(w, "192.0.2.3\ninvalid\n")
		case "/zero":
			fmtText(w, "0.0.0.0/0\n")
		case "/empty":
			fmtText(w, "# comment\n")
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer server.Close()
	d := NewDownloader(zerolog.Nop())
	list, err := d.Download([]string{server.URL + "/good"})
	if err != nil {
		t.Fatal(err)
	}
	if list.TotalCount() != 2 || list.IPv4Subnets[0] != "192.0.2.0/24" || list.IPv6Subnets[0] != "2001:db8::1/128" {
		t.Fatalf("%+v", list)
	}
	for _, path := range []string{"bad", "zero", "empty", "missing"} {
		if list, err := d.Download([]string{server.URL + "/good", server.URL + "/" + path}); err == nil || list != nil {
			t.Fatalf("%s produced a partial list", path)
		}
	}
}
func fmtText(w http.ResponseWriter, s string) { _, _ = w.Write([]byte(s)) }

func TestPersistenceEdits(t *testing.T) {
	saved := "*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n*filter\n:INPUT ACCEPT [0:0]\n:OTHER - [0:0]\n-A INPUT -j OTHER\nCOMMIT\n"
	withRules, err := insertFilter(saved, ":SCANNERS-BLOCK - [0:0]\n", "-A INPUT -j SCANNERS-BLOCK\n-A SCANNERS-BLOCK -j DROP\n")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Index(withRules, "-A INPUT -j SCANNERS-BLOCK") > strings.Index(withRules, "-A INPUT -j OTHER") {
		t.Fatal(withRules)
	}
	if removeLines(withRules, ownRule) != saved {
		t.Fatal("unrelated filter or NAT data changed")
	}
	shared := "create OTHER hash:ip\nadd OTHER 192.0.2.9\ncreate SCANNERS-BLOCK-V4 hash:net\nadd SCANNERS-BLOCK-V4 192.0.2.0/24\n"
	if actual := removeLines(shared, setRecord); actual != "create OTHER hash:ip\nadd OTHER 192.0.2.9\n" {
		t.Fatal(actual)
	}
	if _, err := splitManaged(ufwManagedBlockStart+"\n", ufwManagedBlockStart, ufwManagedBlockEnd); err == nil {
		t.Fatal("accepted incomplete block")
	}
}
