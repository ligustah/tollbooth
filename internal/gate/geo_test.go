package gate

import (
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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

func TestGeoRisk(t *testing.T) {
	maxmind := writeMMDB(t, map[string]mmdbtype.Map{
		"198.51.100.0/24": {"autonomous_system_number": mmdbtype.Uint32(45102)},
		"203.0.113.0/25":  {"country": mmdbtype.Map{"iso_code": mmdbtype.String("CN")}},
	})
	ipinfo := writeMMDB(t, map[string]mmdbtype.Map{
		"192.0.2.0/24": {"asn": mmdbtype.String("AS132203"), "country_code": mmdbtype.String("SG")},
	})
	g := newTestGate(t, map[string]string{
		"TOLLBOOTH_GEOIP_DB":        maxmind + " " + ipinfo,
		"TOLLBOOTH_RISKY_ASNS":      "AS45102 132203",
		"TOLLBOOTH_RISKY_COUNTRIES": "CN",
	})
	for ip, risky := range map[string]bool{
		"198.51.100.9":  true,
		"203.0.113.9":   true,
		"192.0.2.1":     true,
		"203.0.113.200": false,
	} {
		w := do(g, http.MethodGet, "/", nil, withIP(ip))
		if c := classOf(t, w.Body.String()); strings.HasSuffix(c, "-risky") != risky {
			t.Errorf("%s: %d, counted in %s", ip, w.Code, c)
		}
	}
}

func BenchmarkRiskyCIDRs(b *testing.B) {
	var cidrs []netip.Prefix
	for i := range 439 {
		cidrs = append(cidrs, netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(i % 200), byte(i / 200), 0, 0}), 16))
	}
	g := &geoList{cidrs: cidrs}
	ip := netip.MustParseAddr("203.0.113.9")
	for b.Loop() {
		g.match(ip)
	}
}
