package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var allowedProxyOutboundTypes = map[string]bool{
	"vless":       true,
	"vmess":       true,
	"trojan":      true,
	"shadowsocks": true,
	"hysteria2":   true,
	"hysteria":    true,
	"tuic":        true,
	"socks":       true,
	"http":        true,
	"wireguard":   true,
	"shadowtls":   true,
	"anytls":      true,
}

func makeNodeID(nodeType, server string, port int, name string) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%s", nodeType, server, port, name)))
	return hex.EncodeToString(h[:6])
}

// ParseImportInput parses pasted text:
// 1. sing-box JSON (full config, outbound array, or single outbound) - strips all non-outbound blocks for safety
// 2. Single HTTP/HTTPS subscription URL (fetches and recursively parses)
// 3. Base64-encoded proxy URI list
// 4. Plain multi-line proxy URIs (vless://, vmess://, trojan://, ss://, hysteria2://, hy2://, socks5://)
func ParseImportInput(raw string, allowFetchURL bool) ([]Node, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", errors.New("输入内容为空")
	}

	// 1. Try JSON first
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		nodes, err := parseSingBoxJSON(trimmed)
		if err != nil {
			return nil, "", err
		}
		return nodes, "", nil
	}

	// 2. Single-line HTTP(S) subscription URL
	if allowFetchURL && !strings.ContainsAny(trimmed, "\r\n") &&
		(strings.HasPrefix(trimmed, "https://") || strings.HasPrefix(trimmed, "http://")) {
		if u, err := url.Parse(trimmed); err == nil && u.User == nil && u.Host != "" {
			body, err := fetchSubscription(trimmed)
			if err != nil {
				return nil, trimmed, err
			}
			nodes, _, err := ParseImportInput(body, false)
			if err != nil {
				return nil, trimmed, fmt.Errorf("订阅内容解析失败: %w", err)
			}
			return nodes, trimmed, nil
		}
	}

	// 3. Try direct line-by-line URIs
	nodes := parseURILines(trimmed)
	if len(nodes) > 0 {
		return nodes, "", nil
	}

	// 4. Try base64 decoding (standard subscription format)
	if decoded, ok := tryDecodeBase64(trimmed); ok {
		decTrim := strings.TrimSpace(decoded)
		if strings.HasPrefix(decTrim, "{") || strings.HasPrefix(decTrim, "[") {
			if jNodes, err := parseSingBoxJSON(decTrim); err == nil && len(jNodes) > 0 {
				return jNodes, "", nil
			}
		}
		nodes = parseURILines(decTrim)
		if len(nodes) > 0 {
			return nodes, "", nil
		}
	}

	return nil, "", errors.New("未能识别有效节点，请粘贴 vless/vmess/trojan/ss/hysteria2 链接、订阅 URL 或 sing-box JSON")
}

func fetchSubscription(subURL string) (string, error) {
	u, err := url.Parse(subURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("无效的订阅链接")
	}

	doFetch := func(proxyAddr string) (string, error) {
		tr := &http.Transport{
			ResponseHeaderTimeout: 12 * time.Second,
		}
		if proxyAddr != "" {
			if pu, err := url.Parse(proxyAddr); err == nil {
				tr.Proxy = http.ProxyURL(pu)
			}
		}
		client := &http.Client{
			Transport: tr,
			Timeout:   18 * time.Second,
		}
		req, err := http.NewRequest("GET", subURL, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", "sing-box/1.14")
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", fmt.Errorf("订阅服务器返回 HTTP %d", resp.StatusCode)
		}
		limited := io.LimitReader(resp.Body, 4*1024*1024)
		b, err := io.ReadAll(limited)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}

	body, err := doFetch("")
	if err == nil && strings.TrimSpace(body) != "" {
		return body, nil
	}
	// Fallback through local sing-box if already running
	if body2, err2 := doFetch(fmt.Sprintf("http://127.0.0.1:%d", MixedListenPort)); err2 == nil && strings.TrimSpace(body2) != "" {
		return body2, nil
	}
	if err != nil {
		return "", fmt.Errorf("拉取订阅失败: %w", err)
	}
	return "", errors.New("订阅返回内容为空")
}

func parseSingBoxJSON(text string) ([]Node, error) {
	var raw any
	if err := json.Unmarshal([]byte(text), &raw); err != nil {
		return nil, fmt.Errorf("JSON 语法错误: %w", err)
	}

	var candidates []map[string]any
	switch v := raw.(type) {
	case map[string]any:
		if obs, ok := v["outbounds"].([]any); ok {
			for _, item := range obs {
				if m, ok := item.(map[string]any); ok {
					candidates = append(candidates, m)
				}
			}
		} else if _, hasType := v["type"].(string); hasType {
			candidates = append(candidates, v)
		}
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				candidates = append(candidates, m)
			}
		}
	}

	var nodes []Node
	for _, ob := range candidates {
		t, _ := ob["type"].(string)
		t = strings.ToLower(strings.TrimSpace(t))
		if !allowedProxyOutboundTypes[t] {
			continue
		}
		server, _ := ob["server"].(string)
		port := toInt(ob["server_port"])
		if server == "" || port <= 0 || port > 65535 {
			continue
		}
		name, _ := ob["tag"].(string)
		if name == "" {
			name = fmt.Sprintf("%s-%s:%d", t, server, port)
		}
		clean := make(map[string]any, len(ob))
		for k, val := range ob {
			// Strip detour / bind_interface to prevent arbitrary host interface tampering
			if k == "detour" || k == "bind_interface" || k == "routing_mark" {
				continue
			}
			clean[k] = val
		}
		clean["type"] = t
		clean["server"] = server
		clean["server_port"] = port
		nodes = append(nodes, Node{
			ID:       makeNodeID(t, server, port, name),
			Name:     name,
			Type:     t,
			Server:   server,
			Port:     port,
			Outbound: clean,
		})
	}
	if len(nodes) == 0 {
		return nil, errors.New("JSON 中未找到有效的代理 outbound 节点")
	}
	return nodes, nil
}

func parseURILines(text string) []Node {
	var nodes []Node
	seen := make(map[string]bool)
	lines := strings.FieldsFunc(text, func(r rune) bool {
		return r == '\n' || r == '\r'
	})
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var n *Node
		var err error
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "vless://"):
			n, err = parseVLESS(line)
		case strings.HasPrefix(lower, "vmess://"):
			n, err = parseVMess(line)
		case strings.HasPrefix(lower, "trojan://"):
			n, err = parseTrojan(line)
		case strings.HasPrefix(lower, "ss://"):
			n, err = parseShadowsocks(line)
		case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
			n, err = parseHysteria2(line)
		case strings.HasPrefix(lower, "socks5://"), strings.HasPrefix(lower, "socks://"):
			n, err = parseSocks(line)
		}
		if err == nil && n != nil && !seen[n.ID] {
			seen[n.ID] = true
			nodes = append(nodes, *n)
		}
	}
	return nodes
}

func parseVLESS(raw string) (*Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if uuid == "" || host == "" || err != nil || port <= 0 {
		return nil, errors.New("invalid vless")
	}
	q := u.Query()
	name := decodeFragment(u.Fragment, fmt.Sprintf("VLESS-%s:%d", host, port))

	ob := map[string]any{
		"type":        "vless",
		"server":      host,
		"server_port": port,
		"uuid":        uuid,
	}
	if flow := q.Get("flow"); flow != "" {
		ob["flow"] = flow
	}
	sec := strings.ToLower(q.Get("security"))
	if sec == "tls" || sec == "reality" {
		sni := firstNonEmpty(q.Get("sni"), q.Get("peer"), host)
		tlsCfg := map[string]any{
			"enabled":     true,
			"server_name": sni,
		}
		if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" {
			tlsCfg["insecure"] = true
		}
		if alpn := q.Get("alpn"); alpn != "" {
			tlsCfg["alpn"] = splitNonEmpty(alpn, ",")
		}
		if fp := q.Get("fp"); fp != "" {
			tlsCfg["utls"] = map[string]any{
				"enabled":     true,
				"fingerprint": fp,
			}
		}
		if sec == "reality" {
			reality := map[string]any{
				"enabled":    true,
				"public_key": q.Get("pbk"),
			}
			if sid := q.Get("sid"); sid != "" {
				reality["short_id"] = sid
			}
			if _, ok := tlsCfg["utls"]; !ok {
				tlsCfg["utls"] = map[string]any{
					"enabled":     true,
					"fingerprint": "chrome",
				}
			}
			tlsCfg["reality"] = reality
		}
		ob["tls"] = tlsCfg
	}
	applyTransport(ob, strings.ToLower(q.Get("type")), q.Get("host"), q.Get("path"), q.Get("serviceName"))
	return &Node{
		ID:       makeNodeID("vless", host, port, name),
		Name:     name,
		Type:     "vless",
		Server:   host,
		Port:     port,
		Outbound: ob,
	}, nil
}

func parseVMess(raw string) (*Node, error) {
	payload := strings.TrimSpace(raw[len("vmess://"):])
	decoded, ok := tryDecodeBase64(payload)
	if !ok {
		return nil, errors.New("invalid vmess base64")
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(decoded), &m); err != nil {
		return nil, err
	}
	host := toStr(m["add"])
	port := toInt(m["port"])
	uuid := toStr(m["id"])
	if host == "" || port <= 0 || uuid == "" {
		return nil, errors.New("invalid vmess fields")
	}
	name := firstNonEmpty(toStr(m["ps"]), fmt.Sprintf("VMess-%s:%d", host, port))
	sec := firstNonEmpty(toStr(m["scy"]), "auto")
	aid := toInt(m["aid"])

	ob := map[string]any{
		"type":        "vmess",
		"server":      host,
		"server_port": port,
		"uuid":        uuid,
		"security":    sec,
		"alter_id":    aid,
	}
	if strings.EqualFold(toStr(m["tls"]), "tls") {
		sni := firstNonEmpty(toStr(m["sni"]), toStr(m["host"]), host)
		tlsCfg := map[string]any{
			"enabled":     true,
			"server_name": sni,
		}
		if alpn := toStr(m["alpn"]); alpn != "" {
			tlsCfg["alpn"] = splitNonEmpty(alpn, ",")
		}
		if fp := toStr(m["fp"]); fp != "" {
			tlsCfg["utls"] = map[string]any{
				"enabled":     true,
				"fingerprint": fp,
			}
		}
		ob["tls"] = tlsCfg
	}
	applyTransport(ob, strings.ToLower(toStr(m["net"])), toStr(m["host"]), toStr(m["path"]), toStr(m["path"]))
	return &Node{
		ID:       makeNodeID("vmess", host, port, name),
		Name:     name,
		Type:     "vmess",
		Server:   host,
		Port:     port,
		Outbound: ob,
	}, nil
}

func parseTrojan(raw string) (*Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	pass := ""
	if u.User != nil {
		pass = u.User.Username()
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if pass == "" || host == "" || err != nil || port <= 0 {
		return nil, errors.New("invalid trojan")
	}
	q := u.Query()
	name := decodeFragment(u.Fragment, fmt.Sprintf("Trojan-%s:%d", host, port))
	sni := firstNonEmpty(q.Get("sni"), q.Get("peer"), host)
	tlsCfg := map[string]any{
		"enabled":     true,
		"server_name": sni,
	}
	if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" {
		tlsCfg["insecure"] = true
	}
	if alpn := q.Get("alpn"); alpn != "" {
		tlsCfg["alpn"] = splitNonEmpty(alpn, ",")
	}
	ob := map[string]any{
		"type":        "trojan",
		"server":      host,
		"server_port": port,
		"password":    pass,
		"tls":         tlsCfg,
	}
	applyTransport(ob, strings.ToLower(q.Get("type")), q.Get("host"), q.Get("path"), q.Get("serviceName"))
	return &Node{
		ID:       makeNodeID("trojan", host, port, name),
		Name:     name,
		Type:     "trojan",
		Server:   host,
		Port:     port,
		Outbound: ob,
	}, nil
}

func parseShadowsocks(raw string) (*Node, error) {
	body := raw[len("ss://"):]
	frag := ""
	if idx := strings.Index(body, "#"); idx >= 0 {
		frag = body[idx+1:]
		body = body[:idx]
	}
	if idx := strings.Index(body, "?"); idx >= 0 {
		body = body[:idx]
	}
	var method, pass, host string
	var port int
	if strings.Contains(body, "@") {
		parts := strings.SplitN(body, "@", 2)
		userInfo := parts[0]
		if dec, ok := tryDecodeBase64(userInfo); ok && strings.Contains(dec, ":") {
			userInfo = dec
		} else if unesc, err := url.QueryUnescape(userInfo); err == nil {
			userInfo = unesc
		}
		mp := strings.SplitN(userInfo, ":", 2)
		if len(mp) != 2 {
			return nil, errors.New("invalid ss userinfo")
		}
		method, pass = mp[0], mp[1]
		u, err := url.Parse("ss://" + parts[1])
		if err != nil {
			return nil, err
		}
		host = u.Hostname()
		port, err = strconv.Atoi(u.Port())
		if err != nil {
			return nil, err
		}
	} else {
		dec, ok := tryDecodeBase64(body)
		if !ok || !strings.Contains(dec, "@") {
			return nil, errors.New("invalid legacy ss")
		}
		parts := strings.SplitN(dec, "@", 2)
		mp := strings.SplitN(parts[0], ":", 2)
		if len(mp) != 2 {
			return nil, errors.New("invalid legacy ss mp")
		}
		method, pass = mp[0], mp[1]
		u, err := url.Parse("ss://" + parts[1])
		if err != nil {
			return nil, err
		}
		host = u.Hostname()
		port, err = strconv.Atoi(u.Port())
		if err != nil {
			return nil, err
		}
	}
	if method == "" || pass == "" || host == "" || port <= 0 {
		return nil, errors.New("invalid ss fields")
	}
	name := decodeFragment(frag, fmt.Sprintf("SS-%s:%d", host, port))
	ob := map[string]any{
		"type":        "shadowsocks",
		"server":      host,
		"server_port": port,
		"method":      method,
		"password":    pass,
	}
	return &Node{
		ID:       makeNodeID("shadowsocks", host, port, name),
		Name:     name,
		Type:     "shadowsocks",
		Server:   host,
		Port:     port,
		Outbound: ob,
	}, nil
}

func parseHysteria2(raw string) (*Node, error) {
	norm := raw
	if strings.HasPrefix(strings.ToLower(norm), "hy2://") {
		norm = "hysteria2://" + norm[len("hy2://"):]
	}
	u, err := url.Parse(norm)
	if err != nil {
		return nil, err
	}
	pass := ""
	if u.User != nil {
		if p, hasP := u.User.Password(); hasP {
			pass = u.User.Username() + ":" + p
		} else {
			pass = u.User.Username()
		}
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if pass == "" || host == "" || err != nil || port <= 0 {
		return nil, errors.New("invalid hysteria2")
	}
	q := u.Query()
	name := decodeFragment(u.Fragment, fmt.Sprintf("Hy2-%s:%d", host, port))
	sni := firstNonEmpty(q.Get("sni"), host)
	tlsCfg := map[string]any{
		"enabled":     true,
		"server_name": sni,
	}
	if q.Get("insecure") == "1" || q.Get("allowInsecure") == "1" {
		tlsCfg["insecure"] = true
	}
	ob := map[string]any{
		"type":        "hysteria2",
		"server":      host,
		"server_port": port,
		"password":    pass,
		"tls":         tlsCfg,
	}
	if obfs := q.Get("obfs"); obfs != "" && obfs != "none" {
		ob["obfs"] = map[string]any{
			"type":     obfs,
			"password": q.Get("obfs-password"),
		}
	}
	return &Node{
		ID:       makeNodeID("hysteria2", host, port, name),
		Name:     name,
		Type:     "hysteria2",
		Server:   host,
		Port:     port,
		Outbound: ob,
	}, nil
}

func parseSocks(raw string) (*Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if host == "" || err != nil || port <= 0 {
		return nil, errors.New("invalid socks")
	}
	name := decodeFragment(u.Fragment, fmt.Sprintf("SOCKS5-%s:%d", host, port))
	ob := map[string]any{
		"type":        "socks",
		"server":      host,
		"server_port": port,
		"version":     "5",
	}
	if u.User != nil {
		if user := u.User.Username(); user != "" {
			ob["username"] = user
		}
		if pass, ok := u.User.Password(); ok && pass != "" {
			ob["password"] = pass
		}
	}
	return &Node{
		ID:       makeNodeID("socks", host, port, name),
		Name:     name,
		Type:     "socks",
		Server:   host,
		Port:     port,
		Outbound: ob,
	}, nil
}

func applyTransport(ob map[string]any, netType, host, path, serviceName string) {
	switch netType {
	case "ws":
		tr := map[string]any{
			"type": "ws",
			"path": firstNonEmpty(path, "/"),
		}
		if host != "" {
			tr["headers"] = map[string]any{"Host": host}
		}
		ob["transport"] = tr
	case "grpc":
		ob["transport"] = map[string]any{
			"type":         "grpc",
			"service_name": firstNonEmpty(serviceName, path),
		}
	case "httpupgrade":
		tr := map[string]any{
			"type": "httpupgrade",
			"path": firstNonEmpty(path, "/"),
		}
		if host != "" {
			tr["host"] = host
		}
		ob["transport"] = tr
	}
}

func tryDecodeBase64(s string) (string, bool) {
	clean := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", ""))
	if clean == "" {
		return "", false
	}
	encs := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encs {
		if b, err := enc.DecodeString(clean); err == nil && len(b) > 0 {
			return string(b), true
		}
	}
	return "", false
}

func decodeFragment(frag, fallback string) string {
	if frag == "" {
		return fallback
	}
	if dec, err := url.QueryUnescape(frag); err == nil && strings.TrimSpace(dec) != "" {
		return strings.TrimSpace(dec)
	}
	return strings.TrimSpace(frag)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func splitNonEmpty(s, sep string) []string {
	var out []string
	for _, p := range strings.Split(s, sep) {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func toStr(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strconv.FormatInt(int64(x), 10)
	default:
		return fmt.Sprint(x)
	}
}

func toInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}
