package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		printJSON(map[string]any{"ok": false, "message": "missing subcommand"})
		os.Exit(1)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	statePath := fs.String("state", "/opt/games/var/WebApp.singbox.proxy/state.json", "state json path")
	runDir := fs.String("run-dir", "/run/appstore/services/singbox.proxy", "runtime dir")
	singboxBin := fs.String("singbox-bin", "/run/appstore/bin/sing-box", "sing-box binary path")
	inputFile := fs.String("input-file", "", "file containing pasted links/json/sub url")
	replaceNodes := fs.Bool("replace", false, "replace existing nodes")
	nodeID := fs.String("node", "", "node id")
	mode := fs.String("mode", ModeLocalOnly, "proxy mode")
	outPath := fs.String("out", "/run/appstore/services/singbox.proxy/singbox.json", "generated sing-box config path")
	port := fs.Int("port", 18970, "lan drop listen port")
	idleMin := fs.Int("idle-min", 10, "lan drop idle timeout minutes")
	targetURL := fs.String("target", "https://muse.ai", "connectivity test target url")
	_ = fs.Parse(os.Args[2:])

	switch cmd {
	case "init":
		st, err := loadState(*statePath)
		if err != nil {
			fail(err.Error())
		}
		printJSON(buildStatusView(st, *runDir))

	case "status":
		st, err := loadState(*statePath)
		if err != nil {
			fail(err.Error())
		}
		printJSON(buildStatusView(st, *runDir))

	case "import":
		if *inputFile == "" {
			fail("缺少 --input-file 参数")
		}
		b, err := os.ReadFile(*inputFile)
		if err != nil {
			fail(err.Error())
		}
		st, err := loadState(*statePath)
		if err != nil {
			fail(err.Error())
		}
		nodes, subURL, err := ParseImportInput(string(b), true)
		if err != nil {
			fail(err.Error())
		}
		if subURL != "" {
			st.SubscriptionURL = subURL
		}
		if *replaceNodes {
			st.Nodes = nodes
		} else {
			st.Nodes = mergeNodes(st.Nodes, nodes)
		}
		if len(nodes) > 0 {
			st.ActiveNodeID = nodes[0].ID
		}
		if err := GenerateAndValidate(st, *outPath, optionalBin(*singboxBin)); err != nil {
			fail(err.Error())
		}
		if err := saveState(*statePath, st); err != nil {
			fail(err.Error())
		}
		resp := buildStatusView(st, *runDir)
		resp["imported"] = len(nodes)
		resp["message"] = fmt.Sprintf("已导入 %d 个节点（总计 %d 个），并通过 sing-box 校验", len(nodes), len(st.Nodes))
		printJSON(resp)

	case "select":
		st, err := loadState(*statePath)
		if err != nil {
			fail(err.Error())
		}
		found := false
		for _, n := range st.Nodes {
			if n.ID == *nodeID {
				found = true
				break
			}
		}
		if !found {
			fail("未找到指定节点")
		}
		st.ActiveNodeID = *nodeID
		if err := GenerateAndValidate(st, *outPath, optionalBin(*singboxBin)); err != nil {
			fail(err.Error())
		}
		if err := saveState(*statePath, st); err != nil {
			fail(err.Error())
		}
		resp := buildStatusView(st, *runDir)
		resp["message"] = "已切换节点"
		printJSON(resp)

	case "delete-node":
		st, err := loadState(*statePath)
		if err != nil {
			fail(err.Error())
		}
		kept := make([]Node, 0, len(st.Nodes))
		for _, n := range st.Nodes {
			if n.ID != *nodeID {
				kept = append(kept, n)
			}
		}
		st.Nodes = kept
		ensureActiveNode(st)
		if err := saveState(*statePath, st); err != nil {
			fail(err.Error())
		}
		resp := buildStatusView(st, *runDir)
		resp["message"] = "已删除节点"
		printJSON(resp)

	case "clear-nodes":
		st, err := loadState(*statePath)
		if err != nil {
			fail(err.Error())
		}
		st.Nodes = []Node{}
		st.ActiveNodeID = ""
		st.Enabled = false
		if err := saveState(*statePath, st); err != nil {
			fail(err.Error())
		}
		resp := buildStatusView(st, *runDir)
		resp["message"] = "已清空全部节点"
		printJSON(resp)

	case "set-mode":
		if *mode != ModeLocalOnly && *mode != ModeChromiumWhitelist {
			fail("不支持的模式: " + *mode)
		}
		st, err := loadState(*statePath)
		if err != nil {
			fail(err.Error())
		}
		st.Mode = *mode
		if err := saveState(*statePath, st); err != nil {
			fail(err.Error())
		}
		resp := buildStatusView(st, *runDir)
		resp["message"] = "已更新分流模式"
		printJSON(resp)

	case "set-whitelist":
		if *inputFile == "" {
			fail("缺少 --input-file 参数")
		}
		b, err := os.ReadFile(*inputFile)
		if err != nil {
			fail(err.Error())
		}
		st, err := loadState(*statePath)
		if err != nil {
			fail(err.Error())
		}
		lines := strings.FieldsFunc(string(b), func(r rune) bool {
			return r == '\n' || r == '\r' || r == ',' || r == ' ' || r == '\t'
		})
		st.Whitelist = sanitizeWhitelist(lines)
		if len(st.Nodes) > 0 {
			if err := GenerateAndValidate(st, *outPath, optionalBin(*singboxBin)); err != nil {
				fail(err.Error())
			}
		}
		if err := saveState(*statePath, st); err != nil {
			fail(err.Error())
		}
		resp := buildStatusView(st, *runDir)
		resp["message"] = fmt.Sprintf("白名单已更新（共 %d 条，特斯拉官方域名已强制直连保护）", len(st.Whitelist))
		printJSON(resp)

	case "reset-whitelist":
		st, err := loadState(*statePath)
		if err != nil {
			fail(err.Error())
		}
		st.Whitelist = append([]string{}, DefaultWhitelistDomains...)
		if err := saveState(*statePath, st); err != nil {
			fail(err.Error())
		}
		resp := buildStatusView(st, *runDir)
		resp["message"] = "已恢复默认白名单（Meta Muse 套件）"
		printJSON(resp)

	case "generate":
		st, err := loadState(*statePath)
		if err != nil {
			fail(err.Error())
		}
		if err := GenerateAndValidate(st, *outPath, optionalBin(*singboxBin)); err != nil {
			fail(err.Error())
		}
		printJSON(map[string]any{
			"ok":      true,
			"out":     *outPath,
			"mode":    st.Mode,
			"message": "sing-box 安全配置已生成并通过校验",
		})

	case "test-proxy":
		start := time.Now()
		pu, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", MixedListenPort))
		client := &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyURL(pu)},
			Timeout:   8 * time.Second,
		}
		req, err := http.NewRequest("HEAD", *targetURL, nil)
		if err != nil {
			fail(err.Error())
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 Tesla-PlaidBox")
		resp, err := client.Do(req)
		if err != nil {
			fail(fmt.Sprintf("代理连通测试失败 (%s): %v", *targetURL, err))
		}
		_ = resp.Body.Close()
		ms := time.Since(start).Milliseconds()
		printJSON(map[string]any{
			"ok":          true,
			"target":      *targetURL,
			"http_status": resp.StatusCode,
			"latency_ms":  ms,
			"message":     fmt.Sprintf("连通正常：HTTP %d · %d ms", resp.StatusCode, ms),
		})

	case "lan-serve":
		if err := RunLanServer(*statePath, *runDir, optionalBin(*singboxBin), *port, *idleMin); err != nil {
			fail(err.Error())
		}

	default:
		fail("unknown subcommand: " + cmd)
	}
}

func optionalBin(p string) string {
	if p == "" {
		return ""
	}
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p
	}
	return ""
}

func buildStatusView(st *State, runDir string) map[string]any {
	summaries := make([]NodeSummary, 0, len(st.Nodes))
	activeName := ""
	for _, n := range st.Nodes {
		summaries = append(summaries, NodeSummary{
			ID:     n.ID,
			Name:   n.Name,
			Type:   n.Type,
			Server: maskServer(n.Server),
			Port:   n.Port,
		})
		if n.ID == st.ActiveNodeID {
			activeName = n.Name
		}
	}
	var lanInfo LanDropInfo
	if b, err := os.ReadFile(filepath.Join(runDir, "lan_drop.json")); err == nil {
		_ = json.Unmarshal(b, &lanInfo)
	}
	return map[string]any{
		"ok":                 true,
		"enabled":            st.Enabled,
		"show_topbar":        st.ShowTopbar,
		"mode":               st.Mode,
		"mixed_port":         MixedListenPort,
		"redirect_port":      RedirectListenPort,
		"active_node_id":     st.ActiveNodeID,
		"active_node_name":   activeName,
		"subscription_url":   st.SubscriptionURL,
		"nodes":              summaries,
		"whitelist":          st.Whitelist,
		"protected_direct":   ImmutableDirectDomainSuffixes,
		"lan_drop":           lanInfo,
		"default_final_rule": "direct",
	}
}

func maskServer(s string) string {
	if len(s) <= 8 {
		return s
	}
	return s[:4] + "…" + s[len(s)-4:]
}

func printJSON(v any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

func fail(msg string) {
	printJSON(map[string]any{"ok": false, "message": msg})
	os.Exit(1)
}
