package main

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Service struct {
	Name     string `json:"name"`
	Host     string `json:"host"`
	HostFQDN string `json:"fqdn,omitempty"`
	Upstream string `json:"upstream"`
	Auth     string `json:"auth"`
	AuthURL  string `json:"auth_url,omitempty"`
	Bind     string `json:"bind,omitempty"`
}

func dataDir() string {
	if v := os.Getenv("TLSGW_DIR"); v != "" {
		return v
	}
	return "/usr/local/etc/tlsgw"
}

func servicesDir() string   { return filepath.Join(dataDir(), "services") }
func generatedDir() string  { return filepath.Join(dataDir(), "generated") }
func caddyfilePath() string { return filepath.Join(dataDir(), "Caddyfile") }

type Settings struct {
	Domain        string
	TailnetIP     string
	AllowedGroups []string
	AllowedUsers  []string
	Superusers    []string
}

func settingsPath() string { return filepath.Join(dataDir(), "config.yaml") }

func parseSettingsText(data string) Settings {
	s := Settings{}
	listKey := ""
	for _, raw := range strings.Split(data, "\n") {
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "---") {
			continue
		}
		if strings.HasPrefix(trim, "- ") {
			item := strings.ToLower(strings.Trim(strings.TrimSpace(strings.TrimPrefix(trim, "- ")), "\"'"))
			if item == "" {
				continue
			}
			switch listKey {
			case "allowed_groups":
				s.AllowedGroups = append(s.AllowedGroups, item)
			case "allowed_users":
				s.AllowedUsers = append(s.AllowedUsers, item)
			case "superusers":
				s.Superusers = append(s.Superusers, item)
			}
			continue
		}
		k, v, ok := strings.Cut(trim, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		v = strings.Trim(v, "\"'")
		listKey = ""
		switch k {
		case "domain":
			if d := normalizeDomain(v); d != "" {
				s.Domain = d
			}
		case "tailnet_ip":
			s.TailnetIP = v
		case "allowed_groups":
			listKey = "allowed_groups"
			s.AllowedGroups = append(s.AllowedGroups, splitList(v)...)
		case "allowed_users":
			listKey = "allowed_users"
			s.AllowedUsers = append(s.AllowedUsers, splitList(v)...)
		case "superusers":
			listKey = "superusers"
			s.Superusers = append(s.Superusers, splitList(v)...)
		}
	}
	return s
}

func loadSettings() Settings {
	s := Settings{Domain: "hs.example.com"}
	if v := normalizeDomain(os.Getenv("TLSGW_DOMAIN")); v != "" {
		s.Domain = normalizeDomain(v)
	}
	if data, err := os.ReadFile(settingsPath()); err == nil {
		p := parseSettingsText(string(data))
		if p.Domain != "" {
			s.Domain = p.Domain
		}
		if p.TailnetIP != "" {
			s.TailnetIP = p.TailnetIP
		}
		s.AllowedGroups = p.AllowedGroups
		s.AllowedUsers = p.AllowedUsers
		s.Superusers = p.Superusers
	}
	// Env-Fallbacks, falls die Listen in der Datei leer sind
	if len(s.AllowedGroups) == 0 && len(s.AllowedUsers) == 0 && len(s.Superusers) == 0 {
		s.AllowedGroups = splitList(os.Getenv("TLSGW_ALLOWED_GROUPS"))
		s.AllowedUsers = splitList(os.Getenv("TLSGW_ALLOWED_USERS"))
		s.Superusers = splitList(os.Getenv("TLSGW_SUPERUSERS"))
	}
	if s.TailnetIP == "" {
		s.TailnetIP = strings.TrimSpace(os.Getenv("TLSGW_TAILNET_IP"))
	}
	return s
}

func (s Settings) hasAccessLists() bool {
	return len(s.AllowedGroups) > 0 || len(s.AllowedUsers) > 0 || len(s.Superusers) > 0
}

func joinList(items []string) string { return strings.Join(items, ", ") }

func containsStr(items []string, want string) bool {
	for _, it := range items {
		if it == want {
			return true
		}
	}
	return false
}

func saveSettings(s Settings) error {
	var b strings.Builder
	b.WriteString("domain: " + s.Domain + "\n")
	if s.TailnetIP != "" {
		b.WriteString("tailnet_ip: " + s.TailnetIP + "\n")
	}
	writeList := func(key string, items []string) {
		if len(items) == 0 {
			b.WriteString(key + ": []\n")
			return
		}
		b.WriteString(key + ":\n")
		for _, it := range items {
			b.WriteString("  - " + it + "\n")
		}
	}
	writeList("allowed_groups", s.AllowedGroups)
	writeList("allowed_users", s.AllowedUsers)
	writeList("superusers", s.Superusers)
	return os.WriteFile(settingsPath(), []byte(b.String()), 0644)
}

func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	d = strings.Trim(d, ".")
	for _, r := range d {
		if !(r == '.' || r == '-' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return ""
		}
	}
	if !strings.Contains(d, ".") {
		return ""
	}
	return d
}

// normalizeHost kürzt einen FQDN auf das Label unterhalb der Domain.
func normalizeHost(h, domain string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.Trim(h, ".")
	if domain != "" && strings.HasSuffix(h, "."+domain) {
		h = strings.TrimSuffix(h, "."+domain)
	}
	return h
}

// fqdn ergänzt ein Label um die konfigurierte Domain.
func fqdn(host, domain string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.Trim(host, ".")
	if domain == "" || host == "" {
		return host
	}
	if host == domain || strings.HasSuffix(host, "."+domain) {
		return host
	}
	return host + "." + domain
}

func loadService(path string) (Service, error) {
	var s Service
	f, err := os.Open(path)
	if err != nil {
		return s, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "---") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		v = strings.Trim(v, "\"'")
		switch k {
		case "name":
			s.Name = v
		case "host":
			s.Host = v
		case "upstream":
			s.Upstream = v
		case "auth":
			s.Auth = v
		case "auth_url":
			s.AuthURL = v
		case "bind":
			s.Bind = v
		}
	}
	return s, sc.Err()
}

func saveService(s Service) error {
	if err := os.MkdirAll(servicesDir(), 0755); err != nil {
		return err
	}
	if s.Auth == "" {
		s.Auth = "tailnet"
	}
	path := filepath.Join(servicesDir(), s.Name+".yaml")
	body := fmt.Sprintf("name: %s\nhost: %s\nupstream: %s\nauth: %s\n", s.Name, s.Host, s.Upstream, s.Auth)
	if s.AuthURL != "" {
		body += "auth_url: " + s.AuthURL + "\n"
	}
	if s.Bind != "" {
		body += "bind: " + s.Bind + "\n"
	}
	return os.WriteFile(path, []byte(body), 0644)
}

func listServices() ([]Service, error) {
	entries, err := os.ReadDir(servicesDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	domain := loadSettings().Domain
	var out []Service
	for _, e := range entries {
		if e.IsDir() || !(strings.HasSuffix(e.Name(), ".yaml") || strings.HasSuffix(e.Name(), ".yml")) {
			continue
		}
		s, err := loadService(filepath.Join(servicesDir(), e.Name()))
		if err != nil {
			return nil, err
		}
		s.Host = normalizeHost(s.Host, domain)
		s.HostFQDN = fqdn(s.Host, domain)
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func snippet(s Service, domain string) string {
	var b strings.Builder
	b.WriteString(fqdn(s.Host, domain) + " {\n")
	b.WriteString("\timport tlsgw_base\n")
	bind := s.Bind
	if bind == "" {
		bind = "{$TLSGW_BIND}"
	}
	b.WriteString("\tbind " + bind + "\n")
	b.WriteString("\ttls /usr/local/etc/tlsgw/tls/wildcard.pem /usr/local/etc/tlsgw/tls/wildcard.key\n")
	switch s.Auth {
	case "authelia":
		url := s.AuthURL
		if url == "" {
			url = "{$TLSGW_AUTHELIA_URL}"
		}
		b.WriteString("\tforward_auth " + url + " {\n")
		b.WriteString("\t\turi /api/verify?rd={$TLSGW_AUTHELIA_RD}\n")
		b.WriteString("\t\tcopy_headers Remote-User Remote-Groups Remote-Name Remote-Email\n")
		b.WriteString("\t}\n")
	case "whois":
		b.WriteString("\tforward_auth http://127.0.0.1:8088 {\n")
		b.WriteString("\t\turi /auth/whois\n")
		b.WriteString("\t\theader_up X-Forwarded-For {remote_host}\n")
		b.WriteString("\t\tcopy_headers Remote-User Remote-Email Remote-Name\n")
		b.WriteString("\t}\n")
	case "authelia-whois":
		b.WriteString("\t@whoisapp {\n")
		b.WriteString("\t\theader User-Agent okhttp*\n")
		b.WriteString("\t}\n")
		b.WriteString("\thandle @whoisapp {\n")
		b.WriteString("\t\tforward_auth http://127.0.0.1:8088 {\n")
		b.WriteString("\t\t\turi /auth/whois\n")
		b.WriteString("\t\t\theader_up X-Forwarded-For {remote_host}\n")
		b.WriteString("\t\t\tcopy_headers Remote-User Remote-Email Remote-Name\n")
		b.WriteString("\t\t}\n")
		b.WriteString("\t\treverse_proxy " + s.Upstream + "\n")
		b.WriteString("\t}\n")
		b.WriteString("\thandle {\n")
		url := s.AuthURL
		if url == "" {
			url = "{$TLSGW_AUTHELIA_URL}"
		}
		b.WriteString("\t\tforward_auth " + url + " {\n")
		b.WriteString("\t\t\turi /api/verify?rd={$TLSGW_AUTHELIA_RD}\n")
		b.WriteString("\t\t\tcopy_headers Remote-User Remote-Groups Remote-Name Remote-Email\n")
		b.WriteString("\t\t}\n")
		b.WriteString("\t\treverse_proxy " + s.Upstream + "\n")
		b.WriteString("\t}\n")
		b.WriteString("}\n")
		return b.String()
	}
	b.WriteString("\treverse_proxy " + s.Upstream + "\n")
	b.WriteString("}\n")
	return b.String()
}

func render() error {
	svcs, err := listServices()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(generatedDir(), 0755); err != nil {
		return err
	}
	domain := loadSettings().Domain
	// alte Fragmente entfernen
	if old, _ := os.ReadDir(generatedDir()); old != nil {
		for _, e := range old {
			if strings.HasSuffix(e.Name(), ".caddy") {
				_ = os.Remove(filepath.Join(generatedDir(), e.Name()))
			}
		}
	}
	for _, s := range svcs {
		if s.Host == "" || s.Upstream == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(generatedDir(), s.Name+".caddy"), []byte(snippet(s, domain)), 0644); err != nil {
			return err
		}
	}
	return nil
}

func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

type dnsRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// tailnetIP liefert die Tailnet-Adresse dieses Nodes (env hat Vorrang).
func tailnetIP() string {
	if v := strings.TrimSpace(loadSettings().TailnetIP); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("TLSGW_TAILNET_IP")); v != "" {
		return v
	}
	if out, err := exec.Command("tailscale", "ip", "-4").Output(); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				return l
			}
		}
	}
	return ""
}

// syncTailnetRecords spiegelt die tlsgw-Services in die Headscale-extra-records-Datei.
func syncTailnetRecords() error {
	path := strings.TrimSpace(os.Getenv("TLSGW_HEADSCALE_RECORDS"))
	if path == "" {
		return nil
	}
	ip := tailnetIP()
	if ip == "" {
		return nil
	}
	domain := loadSettings().Domain
	svcs, err := listServices()
	if err != nil {
		return err
	}
	want := map[string]string{}
	for _, s := range svcs {
		if h := fqdn(s.Host, domain); h != "" {
			want[h] = ip
		}
	}
	var recs []dnsRecord
	if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
		if err := json.Unmarshal(data, &recs); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	out := make([]dnsRecord, 0, len(recs)+len(want))
	for _, r := range recs {
		n := strings.ToLower(strings.TrimSpace(r.Name))
		if v, ok := want[n]; ok {
			r.Name = n
			r.Value = v
			seen[n] = true
			out = append(out, r)
			continue
		}
		// Veralteter tlsgw-Eintrag? (Name in unserer Domain und zeigt auf uns)
		if strings.HasSuffix(n, "."+domain) && r.Value == ip && !strings.HasPrefix(n, "*.") {
			continue
		}
		out = append(out, r)
	}
	for n, v := range want {
		if !seen[n] {
			out = append(out, dnsRecord{Name: n, Type: "A", Value: v})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	buf, err := json.MarshalIndent(out, "", "    ")
	if err != nil {
		return err
	}
	buf = append(buf, '\n')
	return os.WriteFile(path, buf, 0666)
}

func validate() error {
	out, err := run("caddy", "validate", "--config", caddyfilePath(), "--adapter", "caddyfile")
	if err != nil {
		return fmt.Errorf("caddy validate: %v: %s", err, out)
	}
	return nil
}

func reload() error {
	out, err := run("caddy", "reload", "--config", caddyfilePath(), "--adapter", "caddyfile")
	if err != nil {
		return fmt.Errorf("caddy reload: %v: %s", err, out)
	}
	if err := syncTailnetRecords(); err != nil {
		fmt.Fprintln(os.Stderr, "tailnet dns sync:", err)
	}
	return nil
}

func copyTree(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("copyTree: not a dir: %s", src)
	}
	if err := os.MkdirAll(dst, info.Mode().Perm()); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		sp := filepath.Join(src, e.Name())
		dp := filepath.Join(dst, e.Name())
		if e.IsDir() {
			if err := copyTree(sp, dp); err != nil {
				return err
			}
			continue
		}
		in, err := os.Open(sp)
		if err != nil {
			return err
		}
		out, err := os.Create(dp)
		if err != nil {
			in.Close()
			return err
		}
		_, cpErr := io.Copy(out, in)
		in.Close()
		out.Close()
		if cpErr != nil {
			return cpErr
		}
	}
	return nil
}

func snapshot() (string, error) {
	snap, err := os.MkdirTemp(dataDir(), ".rollback-")
	if err != nil {
		return "", err
	}
	if err := copyTree(servicesDir(), filepath.Join(snap, "services")); err != nil {
		os.RemoveAll(snap)
		return "", err
	}
	if err := copyTree(generatedDir(), filepath.Join(snap, "generated")); err != nil {
		os.RemoveAll(snap)
		return "", err
	}
	return snap, nil
}

func restoreSnapshot(snap string) {
	_ = os.RemoveAll(servicesDir())
	_ = os.RemoveAll(generatedDir())
	_ = copyTree(filepath.Join(snap, "services"), servicesDir())
	_ = copyTree(filepath.Join(snap, "generated"), generatedDir())
}

//go:embed ui.html
var uiHTML string

//go:embed icon.png
var iconPNG []byte

var uiTmpl = template.Must(template.New("ui").Funcs(template.FuncMap{"join": joinList}).Parse(uiHTML))

type whoisCacheEntry struct {
	login   string
	name    string
	expires time.Time
}

var whoisMu sync.Mutex
var whoisCache = map[string]whoisCacheEntry{}

func whoisLookup(ip string) (string, string) {
	whoisMu.Lock()
	if e, ok := whoisCache[ip]; ok && time.Now().Before(e.expires) {
		whoisMu.Unlock()
		return e.login, e.name
	}
	whoisMu.Unlock()
	login, name := "", ""
	if out, err := exec.Command("tailscale", "whois", "--json", ip).Output(); err == nil {
		var w struct {
			UserProfile *struct {
				LoginName   string `json:"LoginName"`
				DisplayName string `json:"DisplayName"`
			} `json:"UserProfile"`
		}
		if json.Unmarshal(out, &w) == nil && w.UserProfile != nil {
			login = w.UserProfile.LoginName
			name = w.UserProfile.DisplayName
		}
	}
	if login != "" {
		whoisMu.Lock()
		whoisCache[ip] = whoisCacheEntry{login: login, name: name, expires: time.Now().Add(60 * time.Second)}
		whoisMu.Unlock()
	}
	return login, name
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || p == "[]" || p == "null" || p == "none" {
			continue
		}
		out = append(out, p)
	}
	return out
}

// accessLevel: ok = Zugriff erlaubt, super = darf Einstellungen/Access-Listen ändern.
func accessLevel(r *http.Request) (userInfo, Settings, bool, bool) {
	st := loadSettings()
	u := userFromHeaders(r)
	if os.Getenv("TLSGW_ALLOW_ANON") == "1" {
		return u, st, true, true
	}
	if u.Login == "" {
		return u, st, false, false
	}
	// Bootstrap: noch keine Listen gesetzt -> jeder angemeldete Nutzer ist Admin.
	if !st.hasAccessLists() {
		u.IsSuper = true
		u.IsAdmin = true
		return u, st, true, true
	}
	for _, s := range st.Superusers {
		if s == u.Login {
			u.IsSuper = true
			u.IsAdmin = true
			return u, st, true, true
		}
	}
	for _, a := range st.AllowedUsers {
		if a == u.Login {
			u.IsAdmin = true
			return u, st, true, false
		}
	}
	for _, g := range u.Groups {
		for _, a := range st.AllowedGroups {
			if g == a {
				u.IsAdmin = true
				return u, st, true, false
			}
		}
	}
	return u, st, false, false
}

func requireUser(w http.ResponseWriter, r *http.Request) bool {
	if os.Getenv("TLSGW_ALLOW_ANON") == "1" {
		return true
	}
	u := userFromHeaders(r)
	if u.Login == "" {
		http.Error(w, "unauthorized (forward_auth required)", http.StatusUnauthorized)
		return false
	}
	_, st, ok, _ := accessLevel(r)
	if !ok {
		msg := "forbidden"
		if st.hasAccessLists() {
			msg = "forbidden: membership in " + joinList(st.AllowedGroups) + " required"
		}
		http.Error(w, msg, http.StatusForbidden)
		return false
	}
	return true
}

// protectedServices dürfen nicht gelöscht oder umbenannt werden.
var protectedServices = map[string]bool{"tlsgw": true}

type userInfo struct {
	Login    string
	Name     string
	Email    string
	Groups   []string
	Initials string
	IsAdmin  bool
	IsSuper  bool
}

type pageData struct {
	Domain    string
	Services  []Service
	Settings  Settings
	User      userInfo
	Bootstrap bool
}

func initials(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "?"
	}
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '.' || r == '-' || r == '_' })
	if len(parts) >= 2 {
		return strings.ToUpper(string([]rune(parts[0])[0]) + string([]rune(parts[1])[0]))
	}
	if len(parts) == 1 {
		r := []rune(parts[0])
		if len(r) > 1 {
			return strings.ToUpper(string(r[:2]))
		}
		return strings.ToUpper(string(r))
	}
	return "?"
}

func userFromHeaders(r *http.Request) userInfo {
	u := userInfo{
		Login:  strings.TrimSpace(r.Header.Get("Remote-User")),
		Name:   strings.TrimSpace(r.Header.Get("Remote-Name")),
		Email:  strings.TrimSpace(r.Header.Get("Remote-Email")),
		Groups: splitList(r.Header.Get("Remote-Groups")),
	}
	if u.Name == "" {
		u.Name = u.Login
	}
	u.Initials = initials(u.Name)
	return u
}

func serve(addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !requireUser(w, r) {
			return
		}
		svcs, _ := listServices()
		u, st, _, _ := accessLevel(r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = uiTmpl.Execute(w, pageData{Domain: st.Domain, Services: svcs, Settings: st, User: u, Bootstrap: !st.hasAccessLists()})
	})
	mux.HandleFunc("/icon.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(iconPNG)
	})
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(iconPNG)
	})
	mux.HandleFunc("/settings", func(w http.ResponseWriter, r *http.Request) {
		if !requireUser(w, r) {
			return
		}
		_, _, _, super := accessLevel(r)
		if r.Method != http.MethodPost {
			http.Redirect(w, r, "/#settings", http.StatusSeeOther)
			return
		}
		if !super {
			http.Error(w, "forbidden: nur Superuser dürfen Einstellungen ändern", http.StatusForbidden)
			return
		}
		_ = r.ParseForm()
		d := normalizeDomain(r.FormValue("domain"))
		if d == "" {
			http.Error(w, "ungültige Domain", http.StatusBadRequest)
			return
		}
		ns := Settings{
			Domain:        d,
			TailnetIP:     strings.TrimSpace(r.FormValue("tailnet_ip")),
			AllowedGroups: splitList(r.FormValue("allowed_groups")),
			AllowedUsers:  splitList(r.FormValue("allowed_users")),
			Superusers:    splitList(r.FormValue("superusers")),
		}
		if ns.TailnetIP != "" && net.ParseIP(ns.TailnetIP) == nil {
			http.Error(w, "ungültige Tailnet-IP", http.StatusBadRequest)
			return
		}
		if ns.hasAccessLists() && len(ns.Superusers) == 0 {
			http.Error(w, "mindestens ein Superuser muss eingetragen sein", http.StatusBadRequest)
			return
		}
		if err := saveSettings(ns); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if err := render(); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if err := validate(); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if err := reload(); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		http.Redirect(w, r, "/#settings", http.StatusSeeOther)
	})
	mux.HandleFunc("/api/services", func(w http.ResponseWriter, r *http.Request) {
		if !requireUser(w, r) {
			return
		}
		svcs, err := listServices()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(svcs)
	})
	mux.HandleFunc("/auth/whois", func(w http.ResponseWriter, r *http.Request) {
		ip := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0])
		if ip == "" {
			ip = strings.TrimSpace(r.Header.Get("X-Real-Ip"))
		}
		if net.ParseIP(ip) == nil {
			http.Error(w, "bad ip", http.StatusBadRequest)
			return
		}
		login, name := whoisLookup(ip)
		if login == "" {
			http.Error(w, "no tailscale identity for "+ip, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Remote-User", login)
		w.Header().Set("Remote-Email", login)
		if name != "" {
			w.Header().Set("Remote-Name", name)
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/add", func(w http.ResponseWriter, r *http.Request) {
		if !requireUser(w, r) {
			return
		}
		if r.Method != http.MethodPost {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		_ = r.ParseForm()
		s := Service{
			Name:     strings.TrimSpace(r.FormValue("name")),
			Host:     strings.TrimSpace(r.FormValue("host")),
			Upstream: strings.TrimSpace(r.FormValue("upstream")),
			Auth:     strings.TrimSpace(r.FormValue("auth")),
		}
		if s.Name == "" || s.Host == "" || s.Upstream == "" ||
			strings.ContainsAny(s.Name, "/\\") {
			http.Error(w, "invalid input", 400)
			return
		}
		snap, snapErr := snapshot()
		if snapErr != nil {
			http.Error(w, snapErr.Error(), 500)
			return
		}
		fail := func(err error) {
			restoreSnapshot(snap)
			os.RemoveAll(snap)
			http.Error(w, err.Error(), 500)
		}
		s.Host = normalizeHost(s.Host, loadSettings().Domain)
		if err := saveService(s); err != nil {
			fail(err)
			return
		}
		if err := render(); err != nil {
			fail(err)
			return
		}
		if err := validate(); err != nil {
			fail(err)
			return
		}
		if err := reload(); err != nil {
			fail(err)
			return
		}
		os.RemoveAll(snap)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("/save", func(w http.ResponseWriter, r *http.Request) {
		if !requireUser(w, r) {
			return
		}
		if r.Method != http.MethodPost {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		_ = r.ParseForm()
		s := Service{
			Name:     strings.TrimSpace(r.FormValue("name")),
			Host:     strings.TrimSpace(r.FormValue("host")),
			Upstream: strings.TrimSpace(r.FormValue("upstream")),
			Auth:     strings.TrimSpace(r.FormValue("auth")),
			AuthURL:  strings.TrimSpace(r.FormValue("authurl")),
			Bind:     strings.TrimSpace(r.FormValue("bind")),
		}
		original := filepath.Base(strings.TrimSpace(r.FormValue("original")))
		if protectedServices[original] && original != s.Name {
			http.Error(w, original+" ist geschützt und kann nicht umbenannt werden", http.StatusForbidden)
			return
		}
		if s.Name == "" || s.Host == "" || s.Upstream == "" ||
			strings.ContainsAny(s.Name, "/\\") {
			http.Error(w, "invalid input", 400)
			return
		}
		snap, snapErr := snapshot()
		if snapErr != nil {
			http.Error(w, snapErr.Error(), 500)
			return
		}
		fail := func(err error) {
			restoreSnapshot(snap)
			os.RemoveAll(snap)
			http.Error(w, err.Error(), 500)
		}
		if original != "" && original != s.Name {
			if err := os.Remove(filepath.Join(servicesDir(), original+".yaml")); err != nil && !os.IsNotExist(err) {
				fail(err)
				return
			}
		}
		s.Host = normalizeHost(s.Host, loadSettings().Domain)
		if s.Host == "" {
			http.Error(w, "invalid host", 400)
			return
		}
		if err := saveService(s); err != nil {
			fail(err)
			return
		}
		if err := render(); err != nil {
			fail(err)
			return
		}
		if err := validate(); err != nil {
			fail(err)
			return
		}
		if err := reload(); err != nil {
			fail(err)
			return
		}
		os.RemoveAll(snap)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("/delete", func(w http.ResponseWriter, r *http.Request) {
		if !requireUser(w, r) {
			return
		}
		if r.Method != http.MethodPost {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		_ = r.ParseForm()
		name := filepath.Base(strings.TrimSpace(r.FormValue("name")))
		if name == "" || name == "." || name == "/" {
			http.Error(w, "invalid name", 400)
			return
		}
		if protectedServices[name] {
			http.Error(w, name+" ist geschützt und kann nicht gelöscht werden", http.StatusForbidden)
			return
		}
		snap, snapErr := snapshot()
		if snapErr != nil {
			http.Error(w, snapErr.Error(), 500)
			return
		}
		fail := func(err error) {
			restoreSnapshot(snap)
			os.RemoveAll(snap)
			http.Error(w, err.Error(), 500)
		}
		if err := os.Remove(filepath.Join(servicesDir(), name+".yaml")); err != nil && !os.IsNotExist(err) {
			fail(err)
			return
		}
		if err := render(); err != nil {
			fail(err)
			return
		}
		if err := validate(); err != nil {
			fail(err)
			return
		}
		if err := reload(); err != nil {
			fail(err)
			return
		}
		os.RemoveAll(snap)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("/apply", func(w http.ResponseWriter, r *http.Request) {
		if !requireUser(w, r) {
			return
		}
		snap, snapErr := snapshot()
		if snapErr != nil {
			http.Error(w, snapErr.Error(), 500)
			return
		}
		fail := func(err error) {
			restoreSnapshot(snap)
			os.RemoveAll(snap)
			http.Error(w, err.Error(), 500)
		}
		if err := render(); err != nil {
			fail(err)
			return
		}
		if err := validate(); err != nil {
			fail(err)
			return
		}
		if err := reload(); err != nil {
			fail(err)
			return
		}
		os.RemoveAll(snap)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	return http.ListenAndServe(addr, mux)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: tlsgw <list|add|remove|render|apply|serve>")
		os.Exit(1)
	}
	switch os.Args[1] {
	case "list":
		svcs, err := listServices()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, s := range svcs {
			fmt.Printf("%s\t%s\t%s\t%s\n", s.Name, s.Host, s.Upstream, s.Auth)
		}
	case "add":
		fs := flag.NewFlagSet("add", flag.ExitOnError)
		name := fs.String("name", "", "")
		host := fs.String("host", "", "")
		upstream := fs.String("upstream", "", "")
		auth := fs.String("auth", "tailnet", "")
		_ = fs.Parse(os.Args[2:])
		if *name == "" || *host == "" || *upstream == "" {
			fmt.Fprintln(os.Stderr, "name, host, upstream required")
			os.Exit(1)
		}
		if err := saveService(Service{Name: *name, Host: *host, Upstream: *upstream, Auth: *auth}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("saved", *name)
	case "remove":
		if len(os.Args) < 3 {
			os.Exit(1)
		}
		name := filepath.Base(os.Args[2])
		if protectedServices[name] {
			fmt.Fprintln(os.Stderr, name+" ist geschützt und kann nicht gelöscht werden")
			os.Exit(1)
		}
		_ = os.Remove(filepath.Join(servicesDir(), name+".yaml"))
	case "render":
		if err := render(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "apply":
		snap, snapErr := snapshot()
		if snapErr != nil {
			fmt.Fprintln(os.Stderr, snapErr)
			os.Exit(1)
		}
		fail := func(err error) {
			restoreSnapshot(snap)
			os.RemoveAll(snap)
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := render(); err != nil {
			fail(err)
		}
		if err := validate(); err != nil {
			fail(err)
		}
		if err := reload(); err != nil {
			fail(err)
		}
		os.RemoveAll(snap)
	case "serve":
		addr := os.Getenv("TLSGW_LISTEN")
		if addr == "" {
			addr = "127.0.0.1:8088"
		}
		fmt.Println("tlsgw config plane listening on", addr)
		if err := serve(addr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown command")
		os.Exit(1)
	}
}
