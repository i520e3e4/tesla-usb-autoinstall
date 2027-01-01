package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// ImmutableDirectDomainSuffixes are HARDCODED and can NEVER be routed through proxy.
// Even if a user tries to add them to the whitelist, sanitizeWhitelist strips them.
var ImmutableDirectDomainSuffixes = []string{
	"tesla.com",
	"tesla.cn",
	"teslamotors.com",
	"tesla.services",
	"ts.la",
	"tesla.app",
	"tesla.internal",
	"local",
	"lan",
	"home.arpa",
	"cn",
}

// DefaultWhitelistDomains are pre-configured for Meta Muse (muse.ai) and its Meta OAuth login chain.
var DefaultWhitelistDomains = []string{
	"muse.ai",
	"meta.com",
	"meta.ai",
	"facebook.com",
	"fbcdn.net",
	"fbsbx.com",
	"facebook.net",
	"instagram.com",
	"cdninstagram.com",
	"whatsapp.com",
	"whatsapp.net",
	"threads.net",
}

const (
	ModeLocalOnly         = "local_only"
	ModeChromiumWhitelist = "chromium_whitelist"

	MixedListenPort    = 7890
	RedirectListenPort = 7892
)

type Node struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Type     string         `json:"type"`
	Server   string         `json:"server"`
	Port     int            `json:"port"`
	Outbound map[string]any `json:"outbound"`
}

type NodeSummary struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Server string `json:"server"`
	Port   int    `json:"port"`
}

type State struct {
	Enabled         bool     `json:"enabled"`
	ShowTopbar      bool     `json:"show_topbar"`
	Mode            string   `json:"mode"`
	ActiveNodeID    string   `json:"active_node_id"`
	SubscriptionURL string   `json:"subscription_url,omitempty"`
	Whitelist       []string `json:"whitelist"`
	Nodes           []Node   `json:"nodes"`
}

func defaultState() *State {
	wl := make([]string, len(DefaultWhitelistDomains))
	copy(wl, DefaultWhitelistDomains)
	return &State{
		Enabled:    false,
		ShowTopbar: true,
		Mode:       ModeLocalOnly,
		Whitelist:  wl,
		Nodes:      []Node{},
	}
}

func loadState(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			st := defaultState()
			return st, saveState(path, st)
		}
		return nil, err
	}
	st := defaultState()
	if err := json.Unmarshal(b, st); err != nil {
		st = defaultState()
		_ = saveState(path, st)
		return st, nil
	}
	if st.Mode != ModeLocalOnly && st.Mode != ModeChromiumWhitelist {
		st.Mode = ModeLocalOnly
	}
	if st.Whitelist == nil {
		st.Whitelist = append([]string{}, DefaultWhitelistDomains...)
	} else {
		st.Whitelist = sanitizeWhitelist(st.Whitelist)
	}
	if st.Nodes == nil {
		st.Nodes = []Node{}
	}
	ensureActiveNode(st)
	return st, nil
}

func saveState(path string, st *State) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	st.Whitelist = sanitizeWhitelist(st.Whitelist)
	ensureActiveNode(st)
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func ensureActiveNode(st *State) {
	if len(st.Nodes) == 0 {
		st.ActiveNodeID = ""
		return
	}
	for _, n := range st.Nodes {
		if n.ID == st.ActiveNodeID {
			return
		}
	}
	st.ActiveNodeID = st.Nodes[0].ID
}

func isForbiddenProxyDomain(dom string) bool {
	dom = strings.ToLower(strings.TrimSpace(dom))
	dom = strings.TrimPrefix(dom, ".")
	for _, bad := range ImmutableDirectDomainSuffixes {
		if dom == bad || strings.HasSuffix(dom, "."+bad) {
			return true
		}
	}
	return false
}

func sanitizeWhitelist(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s := strings.ToLower(strings.TrimSpace(item))
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		// Strip scheme if user pasted a URL like https://muse.ai/chat
		if idx := strings.Index(s, "://"); idx >= 0 {
			s = s[idx+3:]
		}
		if idx := strings.IndexAny(s, "/:?#"); idx >= 0 {
			s = s[:idx]
		}
		s = strings.TrimPrefix(s, "*.")
		s = strings.Trim(s, ".")
		if s == "" || !strings.Contains(s, ".") {
			continue
		}
		if !isValidDomainLabelSet(s) {
			continue
		}
		if isForbiddenProxyDomain(s) {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func isValidDomainLabelSet(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, ch := range s {
		if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.') {
			return false
		}
	}
	return true
}

func findActiveNode(st *State) *Node {
	for i := range st.Nodes {
		if st.Nodes[i].ID == st.ActiveNodeID {
			return &st.Nodes[i]
		}
	}
	if len(st.Nodes) > 0 {
		return &st.Nodes[0]
	}
	return nil
}

// BuildSafeSingBoxConfig generates an immutable, strict-whitelist sing-box v1.14 config.
// Guarantees:
// 1. NEVER creates a TUN interface or touches system DNS (/etc/resolv.conf).
// 2. Hardcodes ip_is_private -> direct and all Tesla/CN domains -> direct as highest priority.
// 3. Routes ONLY explicit whitelist domains to "proxy", with final = "direct".
// 4. Ignores any untrusted routing/inbound/DNS rules from imported subscriptions.
func BuildSafeSingBoxConfig(st *State) ([]byte, error) {
	node := findActiveNode(st)
	if node == nil {
		return nil, errors.New("未配置可用代理节点，请先扫码或粘贴导入节点")
	}
	if len(node.Outbound) == 0 {
		return nil, errors.New("当前选中节点的 outbound 配置为空")
	}

	proxyOut := make(map[string]any, len(node.Outbound)+1)
	for k, v := range node.Outbound {
		proxyOut[k] = v
	}
	proxyOut["tag"] = "proxy"

	inbounds := []map[string]any{
		{
			"type":        "mixed",
			"tag":         "mixed-in",
			"listen":      "127.0.0.1",
			"listen_port": MixedListenPort,
		},
	}
	if st.Mode == ModeChromiumWhitelist {
		inbounds = append(inbounds, map[string]any{
			"type":        "redirect",
			"tag":         "redirect-in",
			"listen":      "127.0.0.1",
			"listen_port": RedirectListenPort,
		})
	}

	rules := []map[string]any{
		{
			"action": "sniff",
		},
		{
			"ip_is_private": true,
			"action":        "route",
			"outbound":      "direct",
		},
		{
			"domain_suffix": ImmutableDirectDomainSuffixes,
			"action":        "route",
			"outbound":      "direct",
		},
	}

	wl := sanitizeWhitelist(st.Whitelist)
	if len(wl) > 0 {
		sortedWL := append([]string{}, wl...)
		sort.Strings(sortedWL)
		rules = append(rules, map[string]any{
			"domain_suffix": sortedWL,
			"action":        "route",
			"outbound":      "proxy",
		})
	}

	cfg := map[string]any{
		"log": map[string]any{
			"level":     "warn",
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers": []map[string]any{
				{
					"type": "local",
					"tag":  "local-dns",
				},
			},
			"final": "local-dns",
		},
		"inbounds": inbounds,
		"outbounds": []map[string]any{
			{
				"type": "direct",
				"tag":  "direct",
			},
			proxyOut,
		},
		"route": map[string]any{
			"default_domain_resolver": "local-dns",
			"rules":                   rules,
			"final":                   "direct",
		},
	}

	return json.MarshalIndent(cfg, "", "  ")
}

func GenerateAndValidate(st *State, outPath, singboxBin string) error {
	data, err := BuildSafeSingBoxConfig(st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.check.%d.json", outPath, os.Getpid())
	if err := os.WriteFile(tmp, append(data, '\n'), 0600); err != nil {
		return err
	}
	if singboxBin != "" {
		cmd := exec.Command(singboxBin, "check", "-c", tmp)
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = os.Remove(tmp)
			msg := strings.TrimSpace(string(out))
			if msg == "" {
				msg = err.Error()
			}
			return fmt.Errorf("sing-box 配置校验失败: %s", msg)
		}
	}
	return os.Rename(tmp, outPath)
}
