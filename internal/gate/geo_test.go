package gate

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

func writeMMDB(t *testing.T, records map[string]mmdbtype.Map) string {
	t.Helper()
	tree, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: "test", IncludeReservedNetworks: true})
	if err != nil {
		t.Fatal(err)
	}
	for cidr, rec := range records {
		_, n, _ := net.ParseCIDR(cidr)
		if err := tree.Insert(n, rec); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "db.mmdb")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := tree.WriteTo(f); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGeoBlocking(t *testing.T) {
	maxmind := writeMMDB(t, map[string]mmdbtype.Map{
		"198.51.100.0/24": {"autonomous_system_number": mmdbtype.Uint32(45102)},
		"203.0.113.0/25":  {"country": mmdbtype.Map{"iso_code": mmdbtype.String("CN")}},
	})
	ipinfo := writeMMDB(t, map[string]mmdbtype.Map{
		"192.0.2.0/24": {"asn": mmdbtype.String("AS132203"), "country_code": mmdbtype.String("SG")},
	})
	g := newTestGate(t, map[string]string{
		"TOLLBOOTH_GEOIP_DB":        maxmind + " " + ipinfo,
		"TOLLBOOTH_BLOCK_ASNS":      "AS45102 132203",
		"TOLLBOOTH_BLOCK_COUNTRIES": "CN",
	})
	for ip, want := range map[string]int{
		"198.51.100.9":  http.StatusForbidden,
		"203.0.113.9":   http.StatusForbidden,
		"192.0.2.1":     http.StatusForbidden,
		"203.0.113.200": http.StatusForbidden, // challenged, not blocked
	} {
		w := do(g, http.MethodGet, "/", nil, withIP(ip))
		blocked := w.Body.String() == "Forbidden"
		if w.Code != want || blocked != (ip != "203.0.113.200") {
			t.Errorf("%s: %d blocked=%v", ip, w.Code, blocked)
		}
	}
}
