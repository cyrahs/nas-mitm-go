package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyrahs/nas-mitm-go/internal/aititle"
	"github.com/cyrahs/nas-mitm-go/internal/ca"
	"github.com/cyrahs/nas-mitm-go/internal/flow"
)

// The aititle handler end to end through the intercepting proxy: a local
// answer, a rewritten upstream answer, and an untouched summary.
func TestAITitleThroughTheProxy(t *testing.T) {
	const prompt = "translate the title"
	var calls atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{
			"index":   0,
			"message": map[string]any{"role": "assistant", "content": "这已经是中文了。\n\n你想让我做什么？"},
		}}})
	}))
	t.Cleanup(origin.Close)

	dir := t.TempDir()
	if err := ca.Generate(dir); err != nil {
		t.Fatal(err)
	}
	authority, err := ca.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	guard, err := aititle.New(aititle.Config{Hosts: []string{"llm.test"}, TitlePrompt: prompt}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	originAddr := origin.Listener.Addr().String()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	upstream := &http.Transport{
		DialContext: func(_ context.Context, network, _ string) (net.Conn, error) {
			return net.Dial(network, originAddr)
		},
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com"},
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: New(Options{Authority: authority, Handlers: []flow.Handler{guard}, Upstream: upstream, Logger: quiet})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(authority.Certificate())
	proxyURL, _ := url.Parse("http://" + listener.Addr().String())
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: clientRoots},
	}}

	ask := func(system, user string) string {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"model": "sonnet", "messages": []map[string]string{
			{"role": "system", "content": system}, {"role": "user", "content": user},
		}})
		resp, err := client.Post("https://llm.test/v1/chat/completions", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var reply struct {
			Choices []struct {
				Message struct{ Content string } `json:"message"`
			} `json:"choices"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&reply); err != nil || len(reply.Choices) == 0 {
			t.Fatalf("status %d, decode %v", resp.StatusCode, err)
		}
		return reply.Choices[0].Message.Content
	}

	if got := ask(prompt, "小米 YU7 交付量破 10 万"); got != "小米 YU7 交付量破 10 万" || calls.Load() != 0 {
		t.Fatalf("Chinese title: %q after %d upstream calls", got, calls.Load())
	}
	if got := ask(prompt, "Apple announces new MacBook Pro"); got != "Apple announces new MacBook Pro" || calls.Load() != 1 {
		t.Fatalf("bad translation not replaced: %q", got)
	}
	if got := ask("summarise", "一篇文章"); got != "这已经是中文了。\n\n你想让我做什么？" || calls.Load() != 2 {
		t.Fatalf("summary touched: %q", got)
	}
}
