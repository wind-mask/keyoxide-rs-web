package main

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	ariadne "codeberg.org/wind_mask/ariadne-identity-go"
	"codeberg.org/wind_mask/ariadne-identity-go/Spec"
)

const profileCacheTTL = 5 * time.Minute

type app struct {
	client    *http.Client
	cache     *profileCache
	templates *template.Template
}

type profileCache struct {
	mu      sync.Mutex
	entries map[string]cachedProfile
	maxSize int
}

type cachedProfile struct {
	entry    *profileEntry
	cachedAt time.Time
}

type profileEntry struct {
	Profile *ASPEProfile
	Claims  []claimView
}

type claimView struct {
	Index              int
	URI                string
	Matched            bool
	Match              Spec.ClaimMatchResult
	ProviderName       string
	ProfileLink        string
	ProofLink          string
	ProfileName        string
	MatchError         string
	VerificationURL    string
	ProviderIconURL    string
	ProviderFaviconURL string
}

type homePageData struct {
	Query string
}

type profilePageData struct {
	Entry *profileEntry
	Error string
}

type claimResultData struct {
	Claim             claimView
	Verified          bool
	VerificationError string
	ProxyDescription  string
}

func newApp(client *http.Client, templates *template.Template) *app {
	if client == nil {
		client = NewASPEHTTPClient()
	}
	if templates == nil {
		templates = template.Must(template.New("pages").ParseFS(assets, "templates/*.html"))
	}
	return &app{
		client:    client,
		cache:     &profileCache{entries: make(map[string]cachedProfile), maxSize: 128},
		templates: templates,
	}
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", a.handleHome)
	mux.HandleFunc("GET /profile", a.handleProfile)
	mux.HandleFunc("GET /claims/verify", a.handleClaimVerify)
	mux.Handle("GET /static/", http.FileServer(http.FS(staticFiles)))
	return mux
}

func (a *app) handleHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		a.handleASPEPath(w, r)
		return
	}
	a.render(w, "index.html", http.StatusOK, homePageData{})
}

func (a *app) handleASPEPath(w http.ResponseWriter, r *http.Request) {
	rawURI, err := url.PathUnescape(strings.TrimPrefix(r.URL.Path, "/"))
	if err != nil || !strings.HasPrefix(strings.ToLower(rawURI), "aspe:") {
		http.NotFound(w, r)
		return
	}
	a.renderProfile(w, r, rawURI)
}

func (a *app) handleProfile(w http.ResponseWriter, r *http.Request) {
	rawURI := r.URL.Query().Get("uri")
	if rawURI == "" {
		a.render(w, "index.html", http.StatusBadRequest, homePageData{Query: rawURI})
		return
	}
	a.renderProfile(w, r, rawURI)
}

func (a *app) renderProfile(w http.ResponseWriter, r *http.Request, rawURI string) {
	entry, err := a.loadProfile(rawURI)
	if err != nil {
		a.render(w, "error.html", http.StatusBadGateway, profilePageData{Error: err.Error()})
		return
	}
	a.render(w, "profile.html", http.StatusOK, profilePageData{Entry: entry})
}

func (a *app) handleClaimVerify(w http.ResponseWriter, r *http.Request) {
	rawURI := r.URL.Query().Get("uri")
	index, err := strconv.Atoi(r.URL.Query().Get("index"))
	if err != nil || index < 0 || rawURI == "" {
		a.render(w, "error.html", http.StatusBadRequest, profilePageData{Error: "验证请求缺少有效的 profile URI 或 claim 索引"})
		return
	}

	entry, err := a.loadProfile(rawURI)
	if err != nil {
		a.render(w, "error.html", http.StatusBadGateway, profilePageData{Error: err.Error()})
		return
	}
	if index >= len(entry.Claims) {
		a.render(w, "error.html", http.StatusBadRequest, profilePageData{Error: "claim 索引超出范围"})
		return
	}
	claim := entry.Claims[index]
	result := claimResultData{Claim: claim}
	if !claim.Matched {
		result.VerificationError = "没有找到可用的服务提供商"
		a.render(w, "claim-result.html", http.StatusOK, result)
		return
	}
	proxys := make(Spec.Proxyst, len(Spec.Proxys)+1)
	for id, proxy := range Spec.Proxys {
		proxys[id] = proxy
	}
	proxys["matrix"] = Spec.MatrixProxy{
		AccessToken: matrixAccessToken(),
	}
	verifier := ariadne.MakeClaimVerifierR(proxys)
	results := verifier([]Spec.ClaimMatchResult{claim.Match}, entry.Profile.URI.String())
	if len(results) != 1 {
		result.VerificationError = "验证器没有返回结果"
		a.render(w, "claim-result.html", http.StatusOK, result)
		return
	}
	verification := results[0]
	if verification.IsError() {
		result.VerificationError = verification.Error().Error()
		a.render(w, "claim-result.html", http.StatusOK, result)
		return
	}
	result.Verified = verification.MustGet().ClaimVerify.Verified
	result.ProxyDescription = verification.MustGet().ClaimVerify.ProxyDescription
	a.render(w, "claim-result.html", http.StatusOK, result)
}

func (a *app) loadProfile(rawURI string) (*profileEntry, error) {
	uri, err := ParseASPEURI(rawURI)
	if err != nil {
		return nil, err
	}
	key := uri.String()
	if entry, ok := a.cache.get(key, time.Now()); ok {
		return entry, nil
	}

	profile, err := FetchASPE(a.client, key)
	if err != nil {
		return nil, err
	}
	entry := &profileEntry{Profile: profile, Claims: makeClaimViews(profile)}
	a.cache.put(key, entry, time.Now())
	return entry, nil
}

func makeClaimViews(profile *ASPEProfile) []claimView {
	claims := make([]Spec.Claim, len(profile.Claims))
	for i, claim := range profile.Claims {
		claims[i] = Spec.NewClaim(claim)
	}
	matches := ariadne.MakeClaimsMatcherR()(claims)
	views := make([]claimView, len(profile.Claims))
	for i, claim := range profile.Claims {
		view := claimView{
			Index:           i,
			URI:             claim,
			VerificationURL: "/claims/verify?uri=" + url.QueryEscape(profile.URI.String()) + "&index=" + strconv.Itoa(i),
		}
		if i >= len(matches) {
			view.MatchError = "匹配器没有返回结果"
			views[i] = view
			continue
		}
		match := matches[i]
		if match.IsError() {
			view.MatchError = match.Error().Error()
			views[i] = view
			continue
		}
		view.Matched = true
		view.Match = match.MustGet()
		view.ProviderName = providerDisplayName(view.Match.ServiceProvider.Id)
		view.ProviderIconURL = providerIconURL(view.Match.ServiceProvider.Id)
		view.ProfileLink = view.Match.ClaimProfile.ProfileLink
		view.ProviderFaviconURL = providerFaviconURL(view.ProfileLink)
		view.ProofLink = view.Match.ClaimProfile.ProofLink
		view.ProfileName = view.Match.ClaimProfile.UserId
		views[i] = view
	}
	return views
}

func providerIconURL(id string) string {
	id = strings.ToLower(id)
	switch id {
	case "github", "forgejo", "misskey", "dns", "openpgp", "matrix", "telegram":
		return "https://design.keyoxide.org/brands/service-providers/" + url.PathEscape(id) + "/icon.svg"
	default:
		return ""
	}
}

func providerFaviconURL(profileLink string) string {
	parsed, err := url.Parse(profileLink)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host + "/favicon.ico"
}

func providerDisplayName(id string) string {
	switch strings.ToLower(id) {
	case "github":
		return "GitHub"
	case "forgejo":
		return "Forgejo"
	case "misskey":
		return "Misskey"
	case "openpgp":
		return "OpenPGP"
	case "matrix":
		return "Matrix"
	case "telegram":
		return "Telegram"
	case "dns":
		return "DNS"
	default:
		return id
	}
}

func (c *profileCache) get(key string, now time.Time) (*profileEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	item, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	if now.Sub(item.cachedAt) >= profileCacheTTL {
		delete(c.entries, key)
		return nil, false
	}
	return item.entry, true
}

func (c *profileCache) put(key string, entry *profileEntry, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= c.maxSize {
		var oldestKey string
		var oldest time.Time
		for candidate, item := range c.entries {
			if oldestKey == "" || item.cachedAt.Before(oldest) {
				oldestKey = candidate
				oldest = item.cachedAt
			}
		}
		if oldestKey != "" {
			delete(c.entries, oldestKey)
		}
	}
	c.entries[key] = cachedProfile{entry: entry, cachedAt: now}
}

func (a *app) render(w http.ResponseWriter, name string, status int, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := a.templates.ExecuteTemplate(w, name, data); err != nil {
		fmt.Printf("渲染模板 %s 失败: %v\n", name, err)
	}
}
