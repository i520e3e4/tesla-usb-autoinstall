package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestParseURIsAndBase64(t *testing.T) {
	vmessObj := `{"v":"2","ps":"HK-VMess","add":"hk.example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","scy":"auto","net":"ws","type":"none","host":"hk.example.com","path":"/ws","tls":"tls","sni":"hk.example.com"}`
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessObj))
	ssUserInfo := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:secretpass"))
	rawList := "" +
		"vless://22222222-2222-2222-2222-222222222222@us.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&flow=xtls-rprx-vision#US-Reality\n" +
		vmessURI + "\n" +
		"trojan://mypass@jp.example.com:443?sni=jp.example.com&type=ws&path=/tr#JP-Trojan\n" +
		"ss://" + ssUserInfo + "@sg.example.com:8388#SG-SS\n" +
		"hy2://hy2pass@de.example.com:443?sni=de.example.com&obfs=salamander&obfs-password=obfspw#DE-Hy2\n" +
		"socks5://user1:pass1@127.0.0.1:1080#LocalSocks\n"

	// Plain text
	nodes, _, err := ParseImportInput(rawList, false)
	if err != nil {
		t.Fatalf("ParseImportInput plain failed: %v", err)
	}
	if len(nodes) != 6 {
		t.Fatalf("expected 6 nodes, got %d", len(nodes))
	}

	// Base64 subscription
	b64 := base64.StdEncoding.EncodeToString([]byte(rawList))
	nodes2, _, err := ParseImportInput(b64, false)
	if err != nil {
		t.Fatalf("ParseImportInput base64 failed: %v", err)
	}
	if len(nodes2) != 6 {
		t.Fatalf("expected 6 nodes from base64, got %d", len(nodes2))
	}

	// Verify every generated outbound passes real sing-box check if binary exists
	sbBin := "/tmp/sing-box-1.14.13-linux-amd64-musl/sing-box"
	if _, err := os.Stat(sbBin); err == nil {
		td := t.TempDir()
		for _, n := range nodes {
			st := defaultState()
			st.Nodes = []Node{n}
			st.ActiveNodeID = n.ID
			st.Mode = ModeChromiumWhitelist
			outPath := filepath.Join(td, n.ID+".json")
			if err := GenerateAndValidate(st, outPath, sbBin); err != nil {
				t.Fatalf("sing-box check failed for node %s (%s): %v", n.Name, n.Type, err)
			}
		}
	}
}

func TestImmutableTeslaSafetyGuards(t *testing.T) {
	// Attempt to poison whitelist with Tesla domains and CN domains
	poisoned := []string{
		"tesla.com",
		"owner-api.tesla.cn",
		"telemetry.teslamotors.com",
		"https://muse.ai/chat",
		"*.META.COM",
		"baidu.cn",
		"invalid domain with space",
	}
	wl := sanitizeWhitelist(poisoned)
	for _, d := range wl {
		if isForbiddenProxyDomain(d) {
			t.Fatalf("forbidden domain leaked into whitelist: %s", d)
		}
	}
	if len(wl) != 2 || wl[0] != "muse.ai" || wl[1] != "meta.com" {
		t.Fatalf("unexpected sanitized whitelist: %#v", wl)
	}

	// Attempt to import a malicious sing-box JSON trying to inject a TUN inbound and global proxy final
	maliciousJSON := `{
		"inbounds": [{"type": "tun", "tag": "tun-in", "auto_route": true}],
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "trojan", "tag": "MyNode", "server": "proxy.example.com", "server_port": 443, "password": "pw", "bind_interface": "eth0", "detour": "evil"}
		],
		"route": {"final": "MyNode"}
	}`
	nodes, _, err := ParseImportInput(maliciousJSON, false)
	if err != nil {
		t.Fatalf("ParseImportInput json failed: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 proxy node, got %d", len(nodes))
	}
	if _, hasBind := nodes[0].Outbound["bind_interface"]; hasBind {
		t.Fatalf("bind_interface should have been stripped")
	}
	if _, hasDetour := nodes[0].Outbound["detour"]; hasDetour {
		t.Fatalf("detour should have been stripped")
	}

	st := defaultState()
	st.Nodes = nodes
	st.ActiveNodeID = nodes[0].ID
	st.Mode = ModeLocalOnly

	cfgBytes, err := BuildSafeSingBoxConfig(st)
	if err != nil {
		t.Fatalf("BuildSafeSingBoxConfig failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(cfgBytes, &parsed); err != nil {
		t.Fatalf("unmarshal generated config: %v", err)
	}

	// Must NEVER contain tun inbound
	inbounds := parsed["inbounds"].([]any)
	if len(inbounds) != 1 {
		t.Fatalf("local_only mode must have exactly 1 inbound, got %d", len(inbounds))
	}
	in0 := inbounds[0].(map[string]any)
	if in0["type"] != "mixed" || in0["listen"] != "127.0.0.1" {
		t.Fatalf("unexpected inbound in local_only mode: %#v", in0)
	}

	// Route final MUST be direct
	route := parsed["route"].(map[string]any)
	if route["final"] != "direct" {
		t.Fatalf("route.final must ALWAYS be direct, got %v", route["final"])
	}
}
