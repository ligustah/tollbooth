package proxy

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func newProxy(t *testing.T, upstream http.Handler, trust bool) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	p := New(Options{
		Upstream:       u,
		PreserveHost:   true,
		TrustForwarded: trust,
		ClientIP:       func(r *http.Request) string { return "203.0.113.7" },
		Log:            slog.New(slog.DiscardHandler),
	})
	front := httptest.NewServer(p)
	t.Cleanup(front.Close)
	return front
}

func TestHeaders(t *testing.T) {
	var got http.Header
	var host string
	front := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, host = r.Header.Clone(), r.Host
	}), true)

	req, _ := http.NewRequest(http.MethodGet, front.URL+"/x?y=1", nil)
	req.Host = "board.example.org"
	req.Header.Set("X-Forwarded-For", "1.1.1.1, 10.0.0.1")
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := (&http.Transport{DisableCompression: true}).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if host != "board.example.org" {
		t.Errorf("Host = %q", host)
	}
	for k, want := range map[string]string{
		"X-Forwarded-For":   "203.0.113.7",
		"X-Real-Ip":         "203.0.113.7",
		"X-Forwarded-Proto": "https",
		"X-Forwarded-Host":  "board.example.org",
		"Accept-Encoding":   "",
	} {
		if v := strings.Join(got.Values(k), ","); v != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}
}

func TestResponseUntouched(t *testing.T) {
	body := []byte("\x1f\x8b not really gzip")
	front := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Set-Cookie", "a=b")
		w.WriteHeader(http.StatusTeapot)
		w.Write(body)
	}), false)

	req, _ := http.NewRequest(http.MethodGet, front.URL, nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := http.DefaultTransport.(*http.Transport).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusTeapot || string(b) != string(body) ||
		resp.Header.Get("Content-Encoding") != "gzip" || resp.Header.Get("Set-Cookie") != "a=b" {
		t.Errorf("altered: %d %q %v", resp.StatusCode, b, resp.Header)
	}
}

func TestStreamingResponse(t *testing.T) {
	release := make(chan struct{})
	front := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
		io.WriteString(w, "data: second\n\n")
	}), false)
	defer close(release)

	resp, err := http.Get(front.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	line := make(chan string, 1)
	go func() {
		l, _ := bufio.NewReader(resp.Body).ReadString('\n')
		line <- l
	}()
	select {
	case l := <-line:
		if l != "data: first\n" {
			t.Errorf("got %q", l)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first event was buffered")
	}
}

func TestLargeUpload(t *testing.T) {
	const size = 17 << 20
	front := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, _ := io.Copy(h, r.Body)
		fmt.Fprintf(w, "%d %x", n, h.Sum(nil))
	}), false)

	data := strings.Repeat("0123456789abcdef", size/16)
	want := fmt.Sprintf("%d %x", size, sha256.Sum256([]byte(data)))
	pr, pw := io.Pipe()
	go func() {
		for i := 0; i < len(data); i += 1 << 16 {
			pw.Write([]byte(data[i : i+1<<16]))
		}
		pw.Close()
	}()
	resp, err := http.Post(front.URL+"/upload", "application/octet-stream", pr)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); string(b) != want {
		t.Errorf("got %q, want %q", b, want)
	}
}

func TestWebSocketUpgrade(t *testing.T) {
	front := newProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "no upgrade", http.StatusBadRequest)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		brw.Flush()
		line, _ := brw.ReadString('\n')
		brw.WriteString("echo ")
		brw.WriteString(line)
		brw.Flush()
	}), false)

	conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(conn, "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	fmt.Fprint(conn, "hello\n")
	if line, _ := br.ReadString('\n'); line != "echo hello\n" {
		t.Errorf("got %q", line)
	}
}
