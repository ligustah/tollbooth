package gate

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"strconv"
	"sync"
)

//go:embed web
var webFS embed.FS

var challengeJS = mustRead("web/challenge.js")

func mustRead(name string) []byte {
	b, err := webFS.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return b
}

// text holds the user-visible strings of the challenge page.
type text struct {
	Heading, Message                 string
	ResubmitHeading, ResubmitMessage string
	NoScript, Fail, Retry            string
	Done, Resend, Back               string
	// Loading is shown after a successful check while the page reloads.
	Loading string
	// UnderAttack is shown while the difficulty is raised; Estimate is
	// filled in by the page with the expected time, replacing "{t}".
	UnderAttack, Estimate string
}

var texts = text{
	Heading:         "One moment…",
	Message:         "Your browser is running a quick check to keep bots out. It takes about a second and only happens once in a while.",
	ResubmitHeading: "Not sent yet",
	ResubmitMessage: "Your browser check had expired, so what you submitted was held back. The check is being renewed now.",
	NoScript:        "This check needs JavaScript. Please enable it and reload the page.",
	Fail:            "The check didn't go through. Please allow cookies for this site, then try again.",
	Retry:           "Try again",
	Loading:         "Done, you're through. Loading the page …",
	Done:            "Done. Send it again to complete your submission (your browser may ask you to confirm), or go back to review it first.",
	Resend:          "Send again",
	Back:            "Go back",
	UnderAttack:     "This site is receiving a lot of automated traffic right now, so the check takes longer than usual. Please keep this tab open.",
	Estimate:        "Expected time on this device: about {t}.",
}

// pageData is what page templates are executed with. Custom templates must
// render {{template "widget" .}} once.
type pageData struct {
	Lang     string
	SiteName string
	Mode     string // "challenge" or "resubmit"
	// UnderAttack is true while this client's difficulty is raised.
	UnderAttack bool
	Heading     string
	Message     string
	T           text
	AssetsURL   string

	Challenge string
	VerifyURL string
	CheckURL  string
	ScriptURL string
}

type pages struct {
	tmpl      *template.Template
	siteName  string
	scriptURL string
	buffers   sync.Pool
}

func newPages(siteName, templatePath string) (*pages, error) {
	sum := sha256.Sum256(challengeJS)
	p := &pages{
		siteName:  siteName,
		scriptURL: Prefix + "static/challenge.js?v=" + hex.EncodeToString(sum[:6]),
		buffers:   sync.Pool{New: func() any { return new(bytes.Buffer) }},
	}
	page := mustRead("web/page.html")
	if templatePath != "" {
		var err error
		if page, err = os.ReadFile(templatePath); err != nil {
			return nil, fmt.Errorf("template: %w", err)
		}
	}
	t, err := template.New("page").Parse(string(mustRead("web/widget.html")))
	if err == nil {
		t, err = t.Parse(string(page))
	}
	if err != nil {
		return nil, fmt.Errorf("template: %w", err)
	}
	p.tmpl = t

	var probe bytes.Buffer
	if err := t.Execute(&probe, p.data("challenge", "1.1.x.y")); err != nil {
		return nil, fmt.Errorf("template: %w", err)
	}
	if bytes.Count(probe.Bytes(), []byte(`id="tollbooth"`)) != 1 {
		return nil, errors.New(`template: must render {{template "widget" .}} exactly once`)
	}
	return p, nil
}

func (p *pages) data(mode, token string) *pageData {
	t := texts
	d := &pageData{
		Lang:      "en",
		SiteName:  p.siteName,
		Mode:      mode,
		Heading:   t.Heading,
		Message:   t.Message,
		T:         t,
		AssetsURL: Prefix + "assets/",
		Challenge: token,
		VerifyURL: Prefix + "verify",
		CheckURL:  Prefix + "check",
		ScriptURL: p.scriptURL,
	}
	if mode == "resubmit" {
		d.Heading, d.Message = t.ResubmitHeading, t.ResubmitMessage
	}
	return d
}

func (p *pages) render(w http.ResponseWriter, status int, d *pageData) error {
	buf := p.buffers.Get().(*bytes.Buffer)
	defer p.buffers.Put(buf)
	buf.Reset()
	if err := p.tmpl.Execute(buf, d); err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(buf.Len()))
	noStore(h)
	w.WriteHeader(status)
	_, err := w.Write(buf.Bytes())
	return err
}

func noStore(h http.Header) {
	h.Set("Cache-Control", "no-store, private")
	h.Set("X-Robots-Tag", "noindex")
}
