package gate

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// jsHarness runs challenge.js in worker mode under node and prints the nonce
// found for seed and difficulty, then the hash rate.
const jsHarness = `
const [src, seed, d] = process.argv.slice(1);
let out;
globalThis.self = { postMessage: (m) => { if (m.nonce !== undefined) out = m.nonce; } };
new Function(require("fs").readFileSync(src, "utf8"))();
const t0 = Date.now();
let total = 0;
for (let i = 0; i < 20; i++) {
  out = undefined;
  self.onmessage({ data: { seed: seed + i, d: +d, start: 0, step: 1 } });
  total += out + 1;
  if (i === 0) console.log(out);
}
console.log(Math.round(total / ((Date.now() - t0) / 1000)));
`

func TestChallengeJSAgreesWithGo(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	src, err := os.CreateTemp(t.TempDir(), "challenge-*.js")
	if err != nil {
		t.Fatal(err)
	}
	src.Write(challengeJS)
	src.Close()

	s := newSigner([]byte(strings.Repeat("k", 32)))
	token := s.newChallenge("203.0.113.7/32", 16, noLineage, "c", "b", time.Now())
	seed := strings.Split(token, ".")[2]

	out, err := exec.Command(node, "-e", jsHarness, src.Name(), seed[:21], "16").CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	lines := strings.Fields(string(out))
	nonce := lines[0]
	if !checkWork(seed[:21]+"0", nonce, 16) {
		t.Errorf("JS nonce %s does not satisfy the Go check", nonce)
	}
	for n := 0; ; n++ {
		if checkWork(seed[:21]+"0", strconv.Itoa(n), 16) {
			if strconv.Itoa(n) != nonce {
				t.Errorf("JS found %s, Go found %d first", nonce, n)
			}
			break
		}
	}
	t.Logf("JS single-thread hash rate: %s/s", lines[1])
}
