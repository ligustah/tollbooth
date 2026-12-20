package gate

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/ligustah/tollbooth/internal/config"
)

// geoBlocker rejects clients by CIDR, and by country or ASN using MaxMind DB
// files in the GeoLite2/DB-IP layout or the IPinfo Lite layout.
type geoBlocker struct {
	dbs       []*maxminddb.Reader
	countries map[string]bool
	asns      map[uint32]bool
	cidrs     []netip.Prefix
}

type geoRecord struct {
	ASN         uint32 `maxminddb:"autonomous_system_number"`
	ASNString   string `maxminddb:"asn"`
	CountryCode string `maxminddb:"country_code"`
	Country     struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

func newGeoBlocker(c *config.Config) (*geoBlocker, error) {
	g := &geoBlocker{
		countries: make(map[string]bool),
		asns:      make(map[uint32]bool),
		cidrs:     c.BlockCIDRs,
	}
	for _, cc := range c.BlockCountries {
		g.countries[cc] = true
	}
	for _, a := range c.BlockASNs {
		g.asns[a] = true
	}
	if len(g.countries) > 0 || len(g.asns) > 0 {
		for _, path := range c.GeoIPDBs {
			db, err := maxminddb.Open(path)
			if err != nil {
				g.close()
				return nil, fmt.Errorf("geoip db %s: %w", path, err)
			}
			g.dbs = append(g.dbs, db)
		}
	}
	return g, nil
}

func (g *geoBlocker) close() {
	for _, db := range g.dbs {
		db.Close()
	}
}

// check returns why ip is blocked, or "".
func (g *geoBlocker) check(ip netip.Addr) string {
	for _, p := range g.cidrs {
		if p.Contains(ip) {
			return "cidr:" + p.String()
		}
	}
	for _, db := range g.dbs {
		var rec geoRecord
		if err := db.Lookup(ip).Decode(&rec); err != nil {
			continue
		}
		asn := rec.ASN
		if asn == 0 && rec.ASNString != "" {
			n, _ := strconv.ParseUint(strings.TrimPrefix(rec.ASNString, "AS"), 10, 32)
			asn = uint32(n)
		}
		if asn != 0 && g.asns[asn] {
			return "asn:AS" + strconv.FormatUint(uint64(asn), 10)
		}
		cc := rec.Country.ISOCode
		if cc == "" {
			cc = rec.CountryCode
		}
		if cc != "" && g.countries[cc] {
			return "country:" + cc
		}
	}
	return ""
}
