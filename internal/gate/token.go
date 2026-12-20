package gate

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/bits"
	"strconv"
	"strings"
	"time"
)

var b64 = base64.RawURLEncoding

// Token errors, also used as log reasons.
var (
	errMalformed = errors.New("malformed")
	errSignature = errors.New("bad-signature")
	errExpired   = errors.New("expired")
	errIPChanged = errors.New("ip-changed")
	errWork      = errors.New("insufficient-work")
	errReplay    = errors.New("replayed")
	// errReturningUsed means the lineage's discount is used up for today.
	errReturningUsed = errors.New("returning-limit")
)

// noLineage marks a challenge for a first-time visitor.
const noLineage = "-"

// signer issues and checks the stateless challenge and pass tokens.
type signer struct {
	challengeKey []byte
	passKey      []byte
	bindKey      []byte
}

func newSigner(secret []byte) *signer {
	derive := func(label string) []byte {
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(label))
		return m.Sum(nil)
	}
	return &signer{
		challengeKey: derive("tollbooth challenge v2"),
		passKey:      derive("tollbooth pass v2"),
		bindKey:      derive("tollbooth bind v2"),
	}
}

func mac(key []byte, parts ...string) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return m.Sum(nil)
}

func randomID(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return b64.EncodeToString(b)
}

// challenge is "<unix>.<difficulty>.<seed>.<lineage>.<class>.<bucket>.<mac>",
// bound to the IP key through the MAC. The proof of work is a decimal nonce
// such that sha256(seed + nonce) has difficulty leading zero bits. lineage is
// the returning visitor's pass lineage, or noLineage; class and bucket name
// the adaptive buckets the challenge was priced for.
type challenge struct {
	issued     time.Time
	difficulty int
	seed       string
	lineage    string
	class      string
	bucket     string
}

func (s *signer) newChallenge(ipKey string, difficulty int, lineage, class, bucket string, now time.Time) string {
	ts := strconv.FormatInt(now.Unix(), 10)
	d := strconv.Itoa(difficulty)
	seed := randomID(16)
	sig := mac(s.challengeKey, ts, d, seed, lineage, class, bucket, ipKey)
	return strings.Join([]string{ts, d, seed, lineage, class, bucket, b64.EncodeToString(sig)}, ".")
}

func (s *signer) parseChallenge(token, ipKey string, ttl time.Duration, now time.Time) (challenge, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 7 || len(parts[2]) != 22 {
		return challenge{}, errMalformed
	}
	sig, err := b64.DecodeString(parts[6])
	if err != nil || !hmac.Equal(sig, mac(s.challengeKey, parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], ipKey)) {
		return challenge{}, errSignature
	}
	ts, err1 := strconv.ParseInt(parts[0], 10, 64)
	d, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return challenge{}, errMalformed
	}
	issued := time.Unix(ts, 0)
	if age := now.Sub(issued); age > ttl || age < -time.Minute {
		return challenge{}, errExpired
	}
	return challenge{issued: issued, difficulty: d, seed: parts[2], lineage: parts[3], class: parts[4], bucket: parts[5]}, nil
}

func validNonce(n string) bool {
	if n == "" || len(n) > 16 {
		return false
	}
	for i := 0; i < len(n); i++ {
		if n[i] < '0' || n[i] > '9' {
			return false
		}
	}
	return true
}

func checkWork(seed, nonce string, difficulty int) bool {
	return validNonce(nonce) && leadingZeroBits(sha256.Sum256([]byte(seed+nonce))) >= difficulty
}

func leadingZeroBits(h [32]byte) int {
	n := 0
	for _, b := range h {
		if b != 0 {
			return n + bits.LeadingZeros8(b)
		}
		n += 8
	}
	return n
}

// pass is "<expiry unix>.<lineage>.<bind>.<mac>". The MAC does not cover the
// IP, so a pass from another IP or past its expiry is still recognisable as
// ours; bind ties it to the IP key. lineage is kept across re-solves.
type pass struct {
	expires time.Time
	lineage string
	bind    string
}

func (s *signer) bind(ipKey string) string {
	return b64.EncodeToString(mac(s.bindKey, ipKey)[:12])
}

func newLineage() string { return randomID(12) }

func (s *signer) newPass(ipKey, lineage string, expires time.Time) string {
	exp := strconv.FormatInt(expires.Unix(), 10)
	bind := s.bind(ipKey)
	return exp + "." + lineage + "." + bind + "." + b64.EncodeToString(mac(s.passKey, exp, lineage, bind))
}

func (s *signer) parsePass(value string) (pass, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 4 {
		return pass{}, errMalformed
	}
	sig, err := b64.DecodeString(parts[3])
	if err != nil || !hmac.Equal(sig, mac(s.passKey, parts[0], parts[1], parts[2])) {
		return pass{}, errSignature
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return pass{}, errMalformed
	}
	return pass{expires: time.Unix(ts, 0), lineage: parts[1], bind: parts[2]}, nil
}

// checkPass returns the parsed pass with a nil error if it admits ipKey now.
// errIPChanged and errExpired come with the pass, so its lineage can be used.
func (s *signer) checkPass(value, ipKey string, now time.Time) (pass, error) {
	p, err := s.parsePass(value)
	switch {
	case err != nil:
		return pass{}, err
	case !hmac.Equal([]byte(p.bind), []byte(s.bind(ipKey))):
		return p, errIPChanged
	case !now.Before(p.expires):
		return p, errExpired
	}
	return p, nil
}
