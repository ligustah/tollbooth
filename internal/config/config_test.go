package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func load(env map[string]string) (*Config, error) {
	return Load(func(k string) string { return env[k] })
}

func TestDefaults(t *testing.T) {
	c, err := load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c.SecretRandom || len(c.Secret) != 32 || c.Difficulty != 16 || c.MaxDifficulty != 28 || c.ChallengeTTL != 30*time.Minute || c.Upstream != nil || c.CookieName != "tollbooth" || c.BotAllowance != 30 {
		t.Errorf("defaults: %+v", c)
	}
	if c.Bots[0].Match != "Googlebot" || len(c.Bots[0].Domains) != 2 {
		t.Errorf("bots: %+v", c.Bots[0])
	}
}

func TestParse(t *testing.T) {
	c, err := load(map[string]string{
		"TOLLBOOTH_SECRET":          strings.Repeat("x", 32),
		"TOLLBOOTH_UPSTREAM":        "http://caddy:8080",
		"TOLLBOOTH_BYPASS_COOKIES":  "mybbuser=^[0-9]+_[A-Za-z0-9]{1,50}$ sid",
		"TOLLBOOTH_BOTS":            "Foobot=Foo.example., Barbot",
		"TOLLBOOTH_RISKY_CIDRS":     "10.0.0.1/8 2001:db8::1",
		"TOLLBOOTH_RISKY_ASNS":      "AS45102, 132203",
		"TOLLBOOTH_RISKY_COUNTRIES": "cn",
		"TOLLBOOTH_GEOIP_DB":        "/data/asn.mmdb /data/country.mmdb",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.BypassCookies) != 2 || !c.BypassCookies[0].Value.MatchString("1_abc") || c.BypassCookies[1].Value != nil {
		t.Errorf("cookies: %+v", c.BypassCookies)
	}
	if len(c.Bots) != 2 || c.Bots[0].Domains[0] != "foo.example" || c.Bots[1].Domains != nil {
		t.Errorf("bots: %+v", c.Bots)
	}
	if c.RiskyCIDRs[0].String() != "10.0.0.0/8" || c.RiskyCIDRs[1].String() != "2001:db8::1/128" {
		t.Errorf("cidrs: %v", c.RiskyCIDRs)
	}
	if c.RiskyASNs[0] != 45102 || c.RiskyASNs[1] != 132203 || c.RiskyCountries[0] != "CN" || len(c.GeoIPDBs) != 2 {
		t.Errorf("geo: %v %v %v", c.RiskyASNs, c.RiskyCountries, c.GeoIPDBs)
	}
}

func TestRiskyCIDRsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cidrs.txt")
	if err := os.WriteFile(path, []byte("# cloud\n192.0.2.0/24  # one\n\n2001:db8::/32, 198.51.100.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := load(map[string]string{"TOLLBOOTH_RISKY_CIDRS": "10.0.0.0/8", "TOLLBOOTH_RISKY_CIDRS_FILE": path})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(c.RiskyCIDRs); got != "[10.0.0.0/8 192.0.2.0/24 2001:db8::/32 198.51.100.7/32]" {
		t.Errorf("cidrs: %s", got)
	}
	if _, err := load(map[string]string{"TOLLBOOTH_RISKY_CIDRS_FILE": path + ".missing"}); err == nil {
		t.Error("missing file accepted")
	}
}

func TestErrors(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"short secret":   {"TOLLBOOTH_SECRET": "short"},
		"bad upstream":   {"TOLLBOOTH_UPSTREAM": "caddy:8080"},
		"difficulty":     {"TOLLBOOTH_DIFFICULTY": "40"},
		"asn without db": {"TOLLBOOTH_RISKY_ASNS": "AS1"},
		"bad regex":      {"TOLLBOOTH_BYPASS_PATH": "("},
		"bad cidr":       {"TOLLBOOTH_RISKY_CIDRS": "nope"},
		"old block list": {"TOLLBOOTH_BLOCK_CIDRS": "10.0.0.0/8"},
	} {
		if _, err := load(env); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
