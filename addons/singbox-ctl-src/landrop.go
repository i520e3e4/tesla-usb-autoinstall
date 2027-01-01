package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

type LanDropInfo struct {
	Running   bool   `json:"running"`
	URL       string `json:"url"`
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
	PID       int    `json:"pid"`
}

func randomToken(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// detectCarLanIP prefers external Wi-Fi / Hotspot / Tailscale interfaces and avoids Tesla internal AP subnets (192.168.90-92.x).
func detectCarLanIP() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "127.0.0.1"
	}
	type cand struct {
		ip   string
		prio int
	}
	var cands []cand
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := strings.ToLower(iface.Name)
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			s := ip4.String()
			prio := 50
			// Deprioritize Tesla internal Autopilot/vehicle subnets
			if strings.HasPrefix(s, "192.168.90.") || strings.HasPrefix(s, "192.168.91.") || strings.HasPrefix(s, "192.168.92.") {
				prio = 10
			} else if strings.HasPrefix(name, "wlan") || strings.HasPrefix(name, "uap") || strings.HasPrefix(name, "ap") || strings.HasPrefix(name, "wlp") {
				prio = 100
			} else if strings.HasPrefix(name, "tailscale") || strings.HasPrefix(name, "zt") {
				prio = 85
			} else if strings.HasPrefix(name, "eth") || strings.HasPrefix(name, "enp") || strings.HasPrefix(name, "usb") {
				prio = 70
			}
			cands = append(cands, cand{ip: s, prio: prio})
		}
	}
	if len(cands) == 0 {
		return "127.0.0.1"
	}
	sort.Slice(cands, func(i, j int) bool {
		return cands[i].prio > cands[j].prio
	})
	return cands[0].ip
}

func RunLanServer(statePath, runDir, singboxBin string, port int, idleMinutes int) error {
	if idleMinutes <= 0 {
		idleMinutes = 10
	}
	token := randomToken(8)
	ip := detectCarLanIP()
	infoPath := filepath.Join(runDir, "lan_drop.json")
	wakePath := filepath.Join(runDir, "wake")
	_ = os.MkdirAll(runDir, 0755)

	var mu sync.Mutex
	lastActive := time.Now()
	touch := func() {
		mu.Lock()
		lastActive = time.Now()
		mu.Unlock()
	}

	writeInfo := func(running bool) {
		info := LanDropInfo{
			Running:   running,
			URL:       fmt.Sprintf("http://%s:%d/?token=%s", ip, port, token),
			IP:        ip,
			Port:      port,
			Token:     token,
			ExpiresAt: time.Now().Add(time.Duration(idleMinutes) * time.Minute).Unix(),
			PID:       os.Getpid(),
		}
		if !running {
			_ = os.Remove(infoPath)
			return
		}
		b, _ := json.MarshalIndent(info, "", "  ")
		tmp := fmt.Sprintf("%s.tmp.%d", infoPath, os.Getpid())
		if err := os.WriteFile(tmp, b, 0644); err == nil {
			_ = os.Rename(tmp, infoPath)
		}
	}

	checkToken := func(r *http.Request) bool {
		t := r.URL.Query().Get("token")
		if t == "" {
			t = r.Header.Get("X-Token")
		}
		return t == token
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !checkToken(r) {
			http.Error(w, "无效或已过期的扫码令牌，请重新在车机屏幕扫码", http.StatusForbidden)
			return
		}
		touch()
		st, err := loadState(statePath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = lanDropTmpl.Execute(w, map[string]any{
			"Token":     token,
			"Whitelist": strings.Join(st.Whitelist, "\n"),
			"Mode":      st.Mode,
			"NodeCount": len(st.Nodes),
			"SubURL":    st.SubscriptionURL,
		})
	})

	mux.HandleFunc("/api/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !checkToken(r) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		touch()
		var body struct {
			Text      string `json:"text"`
			Replace   bool   `json:"replace"`
			Whitelist string `json:"whitelist"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024*1024)).Decode(&body); err != nil {
			writeJSONErr(w, 400, "请求格式错误")
			return
		}
		mu.Lock()
		defer mu.Unlock()
		st, err := loadState(statePath)
		if err != nil {
			writeJSONErr(w, 500, err.Error())
			return
		}

		importedCount := 0
		if strings.TrimSpace(body.Text) != "" {
			nodes, subURL, err := ParseImportInput(body.Text, true)
			if err != nil {
				writeJSONErr(w, 400, err.Error())
				return
			}
			importedCount = len(nodes)
			if subURL != "" {
				st.SubscriptionURL = subURL
			}
			if body.Replace {
				st.Nodes = nodes
			} else {
				st.Nodes = mergeNodes(st.Nodes, nodes)
			}
			if len(nodes) > 0 {
				st.ActiveNodeID = nodes[0].ID
			}
		}

		if strings.TrimSpace(body.Whitelist) != "" {
			lines := strings.FieldsFunc(body.Whitelist, func(r rune) bool {
				return r == '\n' || r == '\r' || r == ',' || r == ' ' || r == '\t'
			})
			st.Whitelist = sanitizeWhitelist(lines)
		}

		if len(st.Nodes) > 0 {
			tmpCfg := filepath.Join(runDir, "lan-validate.json")
			if err := GenerateAndValidate(st, tmpCfg, singboxBin); err != nil {
				_ = os.Remove(tmpCfg)
				writeJSONErr(w, 400, err.Error())
				return
			}
			_ = os.Remove(tmpCfg)
		}

		if err := saveState(statePath, st); err != nil {
			writeJSONErr(w, 500, err.Error())
			return
		}
		_ = os.WriteFile(wakePath, []byte(fmt.Sprintf("%d\n", time.Now().Unix())), 0644)

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":              true,
			"imported":        importedCount,
			"total_nodes":     len(st.Nodes),
			"whitelist_count": len(st.Whitelist),
			"message":         fmt.Sprintf("保存成功：本次导入 %d 个节点（共 %d 个），白名单 %d 条域名（特斯拉官方域名已自动强制直连保护）", importedCount, len(st.Nodes), len(st.Whitelist)),
		})
	})

	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	writeInfo(true)
	defer writeInfo(false)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sigCh:
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = srv.Shutdown(ctx)
				cancel()
				return
			case <-ticker.C:
				mu.Lock()
				idle := time.Since(lastActive)
				mu.Unlock()
				if idle > time.Duration(idleMinutes)*time.Minute {
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					_ = srv.Shutdown(ctx)
					cancel()
					return
				}
			}
		}
	}()

	err = srv.Serve(ln)
	if err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func mergeNodes(existing, incoming []Node) []Node {
	idx := make(map[string]int, len(existing))
	out := append([]Node{}, existing...)
	for i, n := range out {
		idx[n.ID] = i
	}
	for _, n := range incoming {
		if pos, ok := idx[n.ID]; ok {
			out[pos] = n
		} else {
			idx[n.ID] = len(out)
			out = append(out, n)
		}
	}
	return out
}

func writeJSONErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "message": msg})
}

var lanDropTmpl = template.Must(template.New("landrop").Parse(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title>Tesla Sing-Box 手机传配置</title>
<style>
  body { margin:0; padding:16px; background:#0b101b; color:#e5e7eb; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  .card { max-width:600px; margin:0 auto 14px; background:#141c2f; border:1px solid #26324d; border-radius:14px; padding:16px; }
  h1 { margin:0 0 8px; font-size:19px; color:#f8fafc; }
  p { margin:0 0 10px; font-size:13px; color:#94a3b8; line-height:1.5; }
  .safe { background:#0f2922; border:1px solid #166534; color:#86efac; border-radius:10px; padding:10px 12px; font-size:12px; line-height:1.5; margin-bottom:12px; }
  label { display:block; font-size:13px; font-weight:600; margin:12px 0 6px; color:#cbd5e1; }
  textarea { width:100%; box-sizing:border-box; min-height:120px; border-radius:10px; border:1px solid #334155; background:#090d16; color:#f8fafc; padding:10px; font-size:13px; font-family:ui-monospace,SFMono-Regular,monospace; }
  .row { display:flex; gap:10px; align-items:center; margin-top:10px; flex-wrap:wrap; }
  button { flex:1; min-width:140px; border:0; border-radius:10px; padding:12px 16px; font-size:15px; font-weight:600; cursor:pointer; background:#2563eb; color:#fff; }
  button.sec { background:#334155; }
  #msg { margin-top:12px; font-size:13px; line-height:1.5; padding:10px 12px; border-radius:10px; display:none; }
  #msg.ok { display:block; background:#052e16; color:#86efac; border:1px solid #166534; }
  #msg.err { display:block; background:#3b0a0a; color:#fca5a5; border:1px solid #991b1b; }
</style>
</head>
<body>
  <div class="card">
    <h1>Tesla Sing-Box 安全分流配置导入</h1>
    <div class="safe">
      安全锁已启用：仅提取节点信息，自动丢弃订阅自带路由；所有私有网段与特斯拉官方域名强制直连，默认策略 <b>final = direct</b>（仅白名单走代理）。当前已存节点：<b>{{.NodeCount}}</b> 个。
    </div>

    <label for="inp">1. 粘贴节点链接 / 订阅 URL / sing-box JSON（留空则只保存白名单）</label>
    <textarea id="inp" placeholder="支持：&#10;• 订阅链接 https://...&#10;• 节点链接 vless:// / vmess:// / trojan:// / ss:// / hysteria2://&#10;• sing-box JSON 配置（自动只取 outbounds）"></textarea>

    <div class="row">
      <label style="margin:0;font-weight:400;"><input type="checkbox" id="rep"> 替换现有节点（不勾选则追加合并）</label>
    </div>

    <label for="wl">2. 严格代理白名单域名（每行一个，仅命中这些域名才走代理）</label>
    <textarea id="wl" style="min-height:140px;">{{.Whitelist}}</textarea>

    <div class="row">
      <button onclick="submitCfg()">发送到车机并校验</button>
    </div>
    <div id="msg"></div>
  </div>
<script>
const TOKEN = {{printf "%q" .Token}};
async function submitCfg() {
  const msg = document.getElementById('msg');
  msg.className = '';
  msg.style.display = 'none';
  try {
    const res = await fetch('/api/import?token=' + encodeURIComponent(TOKEN), {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-Token': TOKEN},
      body: JSON.stringify({
        text: document.getElementById('inp').value,
        replace: document.getElementById('rep').checked,
        whitelist: document.getElementById('wl').value
      })
    });
    const data = await res.json();
    msg.textContent = data.message || (data.ok ? '成功' : '失败');
    msg.className = data.ok ? 'ok' : 'err';
  } catch (e) {
    msg.textContent = '提交失败：' + e;
    msg.className = 'err';
  }
}
</script>
</body>
</html>`))
