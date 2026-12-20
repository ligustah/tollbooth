package gate

import (
	"hash/fnv"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// ignoredHeaders are added or dropped by proxies, so they say nothing about
// the client.
var ignoredHeaders = map[string]bool{
	"Cookie": true, "Forwarded": true, "Via": true, "X-Real-Ip": true,
	"Content-Length": true, "Content-Type": true,
	"Connection": true, "Keep-Alive": true, "Proxy-Connection": true,
	"Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
}

// fingerprint describes the client software behind a request: its browser
// class, HTTP version, accepted encodings, first language and the set of
// header names it sent. One crawler stack keeps these constant, while real
// browsers spread over many combinations. skip names further headers to
// ignore, such as those the front proxy sets.
func fingerprint(h http.Header, proto string, skip ...string) string {
	names := make([]string, 0, len(h))
	for k := range h {
		if !ignoredHeaders[k] && !strings.HasPrefix(k, "X-Forwarded-") && !slices.Contains(skip, k) {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	sum := fnv.New32a()
	for _, n := range names {
		sum.Write([]byte(n))
		sum.Write([]byte{0})
	}
	return uaClass(h.Get("User-Agent")) + "|" + protoName(proto) + "|" + encodings(h.Get("Accept-Encoding")) + "|" +
		firstLanguage(h.Get("Accept-Language")) + "|" + strconv.FormatUint(uint64(sum.Sum32()), 36)
}

func protoName(p string) string {
	switch {
	case strings.HasPrefix(p, "HTTP/1"):
		return "h1"
	case strings.HasPrefix(p, "HTTP/2"):
		return "h2"
	case strings.HasPrefix(p, "HTTP/3"):
		return "h3"
	}
	return "?"
}

// encodings normalizes an Accept-Encoding list but keeps its order, which is
// fixed for each browser and often differs for imitations.
func encodings(v string) string {
	var out []string
	for e := range strings.SplitSeq(v, ",") {
		e, _, _ = strings.Cut(e, ";")
		if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, "+")
}

func firstLanguage(v string) string {
	first, _, _ := strings.Cut(v, ",")
	first, _, _ = strings.Cut(first, ";")
	if first = strings.ToLower(strings.TrimSpace(first)); first != "" {
		return first
	}
	return "-"
}

// withRisk keeps clients that show risk signals in buckets apart from the
// clean clients of their class, so that their load raises only their price.
func withRisk(class, fp string, signals []string) (string, string) {
	if len(signals) == 0 {
		return class, fp
	}
	return class + "-risky", fp + "|" + strings.Join(signals, "+")
}

// bucketID shortens a fingerprint for embedding in challenge tokens.
func bucketID(fp string) string {
	sum := fnv.New64a()
	sum.Write([]byte(fp))
	return strconv.FormatUint(sum.Sum64(), 36)
}
