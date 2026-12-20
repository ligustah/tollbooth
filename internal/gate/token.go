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
	errWork      = errors.New("insufficient-work")
	errReplay    = errors.New("replayed")
)

// signer issues and checks the stateless challenge and pass tokens.
// Both are bound to the client's IP key through their MAC.
type signer struct {
	challengeKey []byte
	passKey      []byte
}

func newSigner(secret []byte) *signer {
	derive := func(label string) []byte {
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(label))
		return m.Sum(nil)
	}
	return &signer{
		challengeKey: derive("tollbooth challenge v1"),
		passKey:      derive("tollbooth pass v1"),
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

// challenge is "<unix>.<difficulty>.<seed>.<mac>". The proof of work is a
// decimal nonce such that sha256(seed + nonce) has difficulty leading zero bits.
type challenge struct {
	issued     time.Time
	difficulty int
	seed       string
}

func (s *signer) newChallenge(ipKey string, difficulty int, now time.Time) string {
	var r [16]byte
	rand.Read(r[:])
	ts := strconv.FormatInt(now.Unix(), 10)
	d := strconv.Itoa(difficulty)
	seed := b64.EncodeToString(r[:])
	return ts + "." + d + "." + seed + "." + b64.EncodeToString(mac(s.challengeKey, ts, d, seed, ipKey))
}

func (s *signer) parseChallenge(token, ipKey string, ttl time.Duration, now time.Time) (challenge, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 4 || len(parts[2]) != 22 {
		return challenge{}, errMalformed
	}
	sig, err := b64.DecodeString(parts[3])
	if err != nil || !hmac.Equal(sig, mac(s.challengeKey, parts[0], parts[1], parts[2], ipKey)) {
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
	return challenge{issued: issued, difficulty: d, seed: parts[2]}, nil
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

// pass is "<expiry unix>.<mac>".
func (s *signer) newPass(ipKey string, expires time.Time) string {
	exp := strconv.FormatInt(expires.Unix(), 10)
	return exp + "." + b64.EncodeToString(mac(s.passKey, exp, ipKey))
}

func (s *signer) checkPass(value, ipKey string, now time.Time) error {
	exp, sig64, ok := strings.Cut(value, ".")
	if !ok {
		return errMalformed
	}
	sig, err := b64.DecodeString(sig64)
	if err != nil || !hmac.Equal(sig, mac(s.passKey, exp, ipKey)) {
		return errSignature
	}
	ts, err := strconv.ParseInt(exp, 10, 64)
	if err != nil {
		return errMalformed
	}
	if now.Unix() >= ts {
		return errExpired
	}
	return nil
}
