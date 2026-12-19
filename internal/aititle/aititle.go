// Package aititle keeps RSSHub's AI title translation from replacing a title
// with anything but a title.
//
// RSSHub has one switch for its AI work: with OPENAI_INPUT_OPTION=both, every
// feed that asks for ?chatgpt=true gets its titles translated and its articles
// summarised. A Chinese feed wants only the summary, but its titles go to the
// translation prompt as well. Most of the time the model hands them back
// unchanged; now and then it answers the person it thinks it is talking to:
//
//	这个标题本身已经是简体中文了。你想让我做什么处理？比如：
//	- 翻译成英文 ...
//
// and RSSHub, which takes whatever comes back, makes that the title. Measured
// on 2026-12-19 against the rss Pod's own LiteLLM key (model sonnet): 2 of the
// 156 titles in RSSHub's cache were such replies, and a stricter prompt with
// temperature 0 still produced one in 161 live titles. A prompt cannot rule it
// out, so this handler does:
//
//   - A request whose system prompt is RSSHub's title prompt and whose title
//     is already Chinese is answered here with the title itself; the model is
//     never asked. (Traditional Chinese stays traditional: RSSHub's own
//     ?opencc=t2s converts it, and runs after this.)
//   - Any other title goes upstream, and a reply that does not look like one
//     title -- empty, more than one line, or far longer than the original --
//     is replaced with the original title.
//
// Summaries and every other call pass through untouched.
package aititle

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/elazarl/goproxy"

	"github.com/cyrahs/nas-mitm-go/internal/env"
	"github.com/cyrahs/nas-mitm-go/internal/flow"
	"github.com/cyrahs/nas-mitm-go/internal/httpx"
)

// Config holds the tunables.
type Config struct {
	// Hosts are the OpenAI-compatible endpoints RSSHub calls.
	Hosts []string
	// TitlePrompt is RSSHub's OPENAI_PROMPT_TITLE, exactly: it is how a title
	// request is told apart from a summary.
	TitlePrompt string
}

// ConfigFromEnv reads AI_TITLE_HOSTS (comma-separated, default llm.s117.me)
// and AI_TITLE_PROMPT (required).
func ConfigFromEnv() Config {
	var hosts []string
	for _, h := range strings.Split(env.String("AI_TITLE_HOSTS", "llm.s117.me"), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			hosts = append(hosts, h)
		}
	}
	return Config{Hosts: hosts, TitlePrompt: env.String("AI_TITLE_PROMPT", "")}
}

// Handler guards title translations.
type Handler struct {
	cfg Config
	log *slog.Logger
}

// New checks the config.
func New(cfg Config, logger *slog.Logger) (*Handler, error) {
	if strings.TrimSpace(cfg.TitlePrompt) == "" {
		return nil, errors.New("aititle: AI_TITLE_PROMPT is empty; set it to RSSHub's OPENAI_PROMPT_TITLE")
	}
	if len(cfg.Hosts) == 0 {
		return nil, errors.New("aititle: no hosts")
	}
	cfg.TitlePrompt = strings.TrimSpace(cfg.TitlePrompt)
	if logger == nil {
		logger = slog.Default()
	}
	return &Handler{cfg: cfg, log: logger.With("handler", "aititle")}, nil
}

// Name implements flow.Handler.
func (h *Handler) Name() string { return "aititle" }

// Hosts implements flow.Handler.
func (h *Handler) Hosts() []string { return h.cfg.Hosts }

type message struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type chatRequest struct {
	Model    string    `json:"model"`
	Messages []message `json:"messages"`
}

// title returns the title a chat completion request asks to translate, or
// false when it is not a title request.
func (h *Handler) title(body []byte) (string, string, bool) {
	var req chatRequest
	if err := json.Unmarshal(body, &req); err != nil || len(req.Messages) != 2 {
		return "", "", false
	}
	var system, user string
	if req.Messages[0].Role != "system" || req.Messages[1].Role != "user" ||
		json.Unmarshal(req.Messages[0].Content, &system) != nil ||
		json.Unmarshal(req.Messages[1].Content, &user) != nil {
		return "", "", false
	}
	if strings.TrimSpace(system) != h.cfg.TitlePrompt {
		return "", "", false
	}
	return user, req.Model, true
}

// Request answers Chinese titles itself and notes the others.
func (h *Handler) Request(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
	if req.Method != http.MethodPost || !strings.HasSuffix(req.URL.Path, "/chat/completions") || req.Body == nil {
		return req, nil
	}
	body, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	if err != nil {
		return req, nil
	}
	title, model, ok := h.title(body)
	if !ok {
		return req, nil
	}
	if IsChinese(title) {
		h.log.Debug("title is already Chinese; answering it unchanged", "title", title)
		return req, completion(req, model, title)
	}
	flow.StateOf(ctx).Value = title
	return req, nil
}

// Response puts the original title back when the reply is not a title.
func (h *Handler) Response(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
	title, ok := flow.StateOf(ctx).Value.(string)
	if !ok || resp.StatusCode != http.StatusOK {
		return resp
	}
	raw, err := httpx.ReadBody(resp)
	if err != nil {
		return resp
	}
	body, err := httpx.Decode(raw, resp.Header.Get("Content-Encoding"))
	if err != nil {
		return resp
	}
	var reply map[string]any
	if json.Unmarshal(body, &reply) != nil {
		return resp
	}
	content, ok := contentOf(reply)
	if !ok || Plausible(title, content) {
		return resp
	}
	h.log.Warn("translation is not a title; keeping the original", "title", title, "reply", clip(content, 200))
	setContent(reply, title)
	out, err := json.Marshal(reply)
	if err != nil {
		return resp
	}
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	return resp
}

func contentOf(reply map[string]any) (string, bool) {
	choices, _ := reply["choices"].([]any)
	if len(choices) == 0 {
		return "", false
	}
	choice, _ := choices[0].(map[string]any)
	msg, _ := choice["message"].(map[string]any)
	content, ok := msg["content"].(string)
	return content, ok
}

func setContent(reply map[string]any, content string) {
	choice := reply["choices"].([]any)[0].(map[string]any)
	choice["message"].(map[string]any)["content"] = content
}

// completion is an OpenAI chat completion answering with content.
func completion(req *http.Request, model, content string) *http.Response {
	body, _ := json.Marshal(map[string]any{
		"id":      "aititle-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		"object":  "chat.completion",
		"created": time.Now().Unix(),
		"model":   model,
		"choices": []any{map[string]any{
			"index":         0,
			"message":       map[string]any{"role": "assistant", "content": content},
			"finish_reason": "stop",
		}},
	})
	return httpx.Text(req, http.StatusOK, "application/json", body)
}

// IsChinese reports whether s is written in Chinese: it has Han characters,
// no kana or hangul (Japanese and Korean use Han too), and the Han characters
// are not a stray word inside a Latin-script title. Product names and numbers
// in a Chinese headline ("OpenAI 发布 GPT-6，支持 1M 上下文") still count.
func IsChinese(s string) bool {
	var han, latin int
	for _, r := range s {
		switch {
		case unicode.Is(unicode.Han, r):
			han++
		case unicode.In(r, unicode.Hiragana, unicode.Katakana, unicode.Hangul):
			return false
		case r < unicode.MaxLatin1 && unicode.IsLetter(r):
			latin++
		}
	}
	return han > 0 && han*3 >= latin
}

// Plausible reports whether out can stand in for the title in: one line, not
// empty, and not an essay. Chinese runs about half the length of English, so
// three times the original plus some slack is far beyond any real translation
// and well short of a model asking what it should do.
func Plausible(in, out string) bool {
	out = strings.TrimSpace(out)
	if out == "" || strings.ContainsAny(out, "\r\n") {
		return false
	}
	return utf8.RuneCountInString(out) <= 3*utf8.RuneCountInString(in)+30
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
