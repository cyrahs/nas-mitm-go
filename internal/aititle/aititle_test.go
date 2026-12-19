package aititle

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/elazarl/goproxy"

	"github.com/cyrahs/nas-mitm-go/internal/flow"
)

const prompt = "Translate the title into Simplified Chinese; return Chinese as it is."

func newHandler(t *testing.T) *Handler {
	t.Helper()
	h, err := New(Config{Hosts: []string{"llm.s117.me"}, TitlePrompt: prompt}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func chat(t *testing.T, system, user string) *http.Request {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"model":       "sonnet",
		"temperature": 0,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
	})
	return httptest.NewRequest(http.MethodPost, "https://llm.s117.me/v1/chat/completions", bytes.NewReader(body))
}

func ctxFor(h *Handler) *goproxy.ProxyCtx {
	return &goproxy.ProxyCtx{UserData: &flow.State{Handler: h}}
}

func answer(t *testing.T, resp *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get("Content-Encoding") == "gzip" {
		r, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		body, _ = io.ReadAll(r)
	}
	var reply struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &reply); err != nil || len(reply.Choices) != 1 {
		t.Fatalf("not a completion: %s (%v)", body, err)
	}
	return reply.Choices[0].Message.Content
}

func upstream(content string, gz bool) *http.Response {
	body, _ := json.Marshal(map[string]any{
		"id":      "x",
		"usage":   map[string]int{"total_tokens": 9},
		"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": content}}},
	})
	header := http.Header{"Content-Type": {"application/json"}}
	if gz {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write(body)
		_ = w.Close()
		body = buf.Bytes()
		header.Set("Content-Encoding", "gzip")
	}
	return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(bytes.NewReader(body))}
}

func TestAChineseTitleIsAnsweredWithoutTheModel(t *testing.T) {
	h := newHandler(t)
	title := "IT早报 1219：123 云盘免费用户基础服务保留；Anthropic 市值破 2 万亿美元..."
	ctx := ctxFor(h)
	_, resp := h.Request(chat(t, prompt, title), ctx)
	if resp == nil {
		t.Fatal("went upstream")
	}
	if got := answer(t, resp); got != title {
		t.Fatalf("got %q", got)
	}
}

func TestAForeignTitleGoesUpstreamWithItsBodyIntact(t *testing.T) {
	h := newHandler(t)
	req := chat(t, prompt, "Apple announces new MacBook Pro")
	want, _ := io.ReadAll(chat(t, prompt, "Apple announces new MacBook Pro").Body)
	next, resp := h.Request(req, ctxFor(h))
	if resp != nil {
		t.Fatal("answered locally")
	}
	got, _ := io.ReadAll(next.Body)
	if !bytes.Equal(got, want) || next.ContentLength != int64(len(want)) {
		t.Fatalf("body changed: %s", got)
	}
}

func TestAGoodTranslationPassesThrough(t *testing.T) {
	h := newHandler(t)
	ctx := ctxFor(h)
	h.Request(chat(t, prompt, "Apple announces new MacBook Pro"), ctx)
	if got := answer(t, h.Response(upstream("苹果发布新款 MacBook Pro", true), ctx)); got != "苹果发布新款 MacBook Pro" {
		t.Fatalf("got %q", got)
	}
}

func TestAReplyThatIsNotATitleIsReplacedWithTheOriginal(t *testing.T) {
	h := newHandler(t)
	title := "Asian woman shot by off-duty federal agent: dashcam released"
	for _, reply := range []string{
		"你发来的是一条新闻标题，没有附带具体问题或要求。\n\n你想让我做什么？例如：\n- 翻译成英文",
		"",
		strings.Repeat("这是一段很长的解释。", 40),
	} {
		for _, gz := range []bool{false, true} {
			ctx := ctxFor(h)
			h.Request(chat(t, prompt, title), ctx)
			resp := h.Response(upstream(reply, gz), ctx)
			if got := answer(t, resp); got != title {
				t.Fatalf("reply %q (gzip %v): got %q", reply, gz, got)
			}
			if resp.Header.Get("Content-Encoding") != "" {
				t.Fatal("rewritten body still claims an encoding")
			}
		}
	}
}

func TestSummariesAndOtherCallsAreLeftAlone(t *testing.T) {
	h := newHandler(t)
	for _, req := range []*http.Request{
		chat(t, "Please summarize the following article.", "这是一篇中文文章。"),
		httptest.NewRequest(http.MethodGet, "https://llm.s117.me/v1/models", nil),
	} {
		ctx := ctxFor(h)
		if _, resp := h.Request(req, ctx); resp != nil {
			t.Fatalf("%s answered locally", req.URL)
		}
		reply := upstream("这是一段很长的解释。\n第二行。", false)
		if h.Response(reply, ctx) != reply || flow.StateOf(ctx).Value != nil {
			t.Fatal("touched a non-title call")
		}
	}
}

func TestAnUpstreamErrorIsLeftForRSSHubToHandle(t *testing.T) {
	h := newHandler(t)
	ctx := ctxFor(h)
	h.Request(chat(t, prompt, "Apple announces new MacBook Pro"), ctx)
	resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}
	if h.Response(resp, ctx) != resp {
		t.Fatal("rewrote an error")
	}
}

func TestIsChinese(t *testing.T) {
	for s, want := range map[string]bool{
		"苹果 iPhone 18 Pro 曝光：全新 A20 芯片，起售价 7999 元":      true,
		"OpenAI 发布 GPT-6，支持 1M 上下文":                     true,
		"「中英」亚裔女遭休班联邦执法者枪杀：行车记录仪公开":                     true,
		"沙丘3電影服裝靈感來自達賴喇嘛 中國試映場取消":                       true,
		"唐纳德・特朗普签署行政令":                                  true,
		"Apple announces new MacBook Pro with M6 chip":  false,
		"Ask HN: What are you working on?":              false,
		"新型コロナ、冬の流行に備えワクチン接種を呼びかけ":                      false,
		"삼성전자 新제품 발표":                                   false,
		"China's 躺平 youth push back against long hours": false,
		"": false,
	} {
		if got := IsChinese(s); got != want {
			t.Errorf("IsChinese(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestNewNeedsThePrompt(t *testing.T) {
	if _, err := New(Config{Hosts: []string{"llm.s117.me"}}, nil); err == nil {
		t.Fatal("accepted an empty prompt")
	}
}
