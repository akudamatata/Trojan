package sub

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// RuleStore 规则缓存持久化抽象（解耦 LevelDB，便于测试）
type RuleStore interface {
	Get(key string) (string, error)
	Set(key, val string) error
}

// ACLGroupDef 解析后的 ACL4SSR 策略组定义
type ACLGroupDef struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Refs      []string `json:"refs"`      // 包含 []组名 或正则匹配表达式
	URL       string   `json:"url,omitempty"`
	Interval  int      `json:"interval,omitempty"`
	Tolerance int      `json:"tolerance,omitempty"`
}

// ACLBundle 已编译的 ACL4SSR 规则与策略组集合
type ACLBundle struct {
	Template  string        `json:"template"`
	Groups    []ACLGroupDef `json:"groups"`
	Rules     []string      `json:"rules"`
	UpdatedAt string        `json:"updated_at"`
}

const cacheKeyPrefix = "acl4ssr_bundle_"

var presetINIURLs = map[string]string{
	TemplateACLOnline:  "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/config/ACL4SSR_Online.ini",
	TemplateACLNoAuto:  "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/config/ACL4SSR_Online_NoAuto.ini",
	TemplateACLAdblock: "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/config/ACL4SSR_Online_AdblockPlus.ini",
	TemplateACLMini:    "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/config/ACL4SSR_Online_Mini.ini",
}

// PresetOptions 返回所有可用模板选项说明
func PresetOptions() []map[string]string {
	return []map[string]string{
		{"value": TemplateACLNoAuto, "label": "ACL4SSR_Online_NoAuto (无自动测速，推荐单/双节点)"},
		{"value": TemplateACLOnline, "label": "ACL4SSR_Online (默认完整版)"},
		{"value": TemplateACLAdblock, "label": "ACL4SSR_Online_AdblockPlus (去广告增强版)"},
		{"value": TemplateACLMini, "label": "ACL4SSR_Online_Mini (精简版)"},
		{"value": TemplateCustom, "label": "自定义 Clash 规则 (兼容旧版 clashRules)"},
	}
}

// LoadTemplateBundle 从缓存加载模板规则，若无缓存则返回内置离线兜底规则
func LoadTemplateBundle(tpl string, store RuleStore) ACLBundle {
	if store != nil {
		if raw, err := store.Get(cacheKeyPrefix + tpl); err == nil && raw != "" {
			var b ACLBundle
			if err := json.Unmarshal([]byte(raw), &b); err == nil && len(b.Rules) > 0 && len(b.Groups) > 0 {
				return b
			}
		}
	}
	return fallbackBundle(tpl)
}

// SyncAllPresets 从 GitHub 同步所有 ACL4SSR 预设并写入缓存
func SyncAllPresets(githubProxy string, store RuleStore) error {
	if store == nil {
		return fmt.Errorf("rule store is nil")
	}
	client := &http.Client{Timeout: 15 * time.Second}
	listCache := make(map[string][]string)
	var mu sync.Mutex

	fetchText := func(rawURL string) (string, error) {
		targetURL := applyGithubProxy(rawURL, githubProxy)
		resp, err := client.Get(targetURL)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("http %d for %s", resp.StatusCode, targetURL)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		if err != nil {
			return "", err
		}
		return string(data), nil
	}

	var firstErr error
	for tpl, iniURL := range presetINIURLs {
		iniContent, err := fetchText(iniURL)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		bundle, err := ParseACL4SSRINI(tpl, iniContent, func(listURL string) ([]string, error) {
			mu.Lock()
			if cached, ok := listCache[listURL]; ok {
				mu.Unlock()
				return cached, nil
			}
			mu.Unlock()

			body, err := fetchText(listURL)
			if err != nil {
				return nil, err
			}
			lines := parseListLines(body)
			mu.Lock()
			listCache[listURL] = lines
			mu.Unlock()
			return lines, nil
		})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		bundle.UpdatedAt = time.Now().Format("2006-01-02 15:04:05")
		if encoded, err := json.Marshal(bundle); err == nil {
			if err := store.Set(cacheKeyPrefix+tpl, string(encoded)); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func applyGithubProxy(rawURL, proxy string) string {
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		return rawURL
	}
	if !strings.HasSuffix(proxy, "/") {
		proxy += "/"
	}
	return proxy + rawURL
}

// ParseACL4SSRINI 解析 ACL4SSR .ini 配置文件，并展开其中的远程 .list 规则
func ParseACL4SSRINI(tpl, iniContent string, fetchList func(url string) ([]string, error)) (ACLBundle, error) {
	bundle := ACLBundle{
		Template: tpl,
	}

	type rulesetEntry struct {
		group string
		src   string
	}
	var rulesets []rulesetEntry

	lines := strings.Split(iniContent, "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		if strings.HasPrefix(line, "ruleset=") {
			val := strings.TrimPrefix(line, "ruleset=")
			parts := strings.SplitN(val, ",", 2)
			if len(parts) == 2 {
				rulesets = append(rulesets, rulesetEntry{
					group: strings.TrimSpace(parts[0]),
					src:   strings.TrimSpace(parts[1]),
				})
			}
		} else if strings.HasPrefix(line, "custom_proxy_group=") {
			val := strings.TrimPrefix(line, "custom_proxy_group=")
			if g, ok := parseCustomProxyGroup(val); ok {
				bundle.Groups = append(bundle.Groups, g)
			}
		}
	}

	// 并发拉取远程 .list 规则并按原顺序组装
	resolved := make([][]string, len(rulesets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)

	for i, rs := range rulesets {
		if strings.HasPrefix(rs.src, "[]") {
			inline := strings.TrimPrefix(rs.src, "[]")
			if rule := formatInlineRule(inline, rs.group); rule != "" {
				resolved[i] = []string{rule}
			}
			continue
		}
		if !strings.HasPrefix(rs.src, "http://") && !strings.HasPrefix(rs.src, "https://") {
			continue
		}
		if fetchList == nil {
			continue
		}
		wg.Add(1)
		go func(idx int, entry rulesetEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			listLines, err := fetchList(entry.src)
			if err != nil {
				return
			}
			out := make([]string, 0, len(listLines))
			for _, l := range listLines {
				if r := formatClashRule(l, entry.group); r != "" {
					out = append(out, r)
				}
			}
			resolved[idx] = out
		}(i, rs)
	}
	wg.Wait()

	for _, chunk := range resolved {
		bundle.Rules = append(bundle.Rules, chunk...)
	}
	if len(bundle.Rules) == 0 {
		return bundle, fmt.Errorf("parsed empty ruleset for %s", tpl)
	}
	return bundle, nil
}

// parseCustomProxyGroup 解析 ACL4SSR custom_proxy_group 行（以 ` 分隔）
func parseCustomProxyGroup(line string) (ACLGroupDef, bool) {
	parts := strings.Split(line, "`")
	if len(parts) < 3 {
		return ACLGroupDef{}, false
	}
	g := ACLGroupDef{
		Name: strings.TrimSpace(parts[0]),
		Type: strings.TrimSpace(parts[1]),
	}
	if g.Name == "" || g.Type == "" {
		return ACLGroupDef{}, false
	}

	// 判断结尾是否为测速参数 (url`interval,,tolerance)
	endIdx := len(parts)
	if g.Type == "url-test" || g.Type == "fallback" || g.Type == "load-balance" {
		if len(parts) >= 5 && strings.HasPrefix(strings.TrimSpace(parts[len(parts)-2]), "http") {
			g.URL = strings.TrimSpace(parts[len(parts)-2])
			timing := strings.Split(strings.TrimSpace(parts[len(parts)-1]), ",")
			if len(timing) > 0 {
				fmt.Sscanf(timing[0], "%d", &g.Interval)
			}
			if len(timing) > 2 {
				fmt.Sscanf(timing[2], "%d", &g.Tolerance)
			}
			if g.Interval <= 0 {
				g.Interval = 300
			}
			endIdx = len(parts) - 2
		}
	}

	for i := 2; i < endIdx; i++ {
		ref := strings.TrimSpace(parts[i])
		if ref != "" {
			g.Refs = append(g.Refs, ref)
		}
	}
	return g, true
}

func parseListLines(body string) []string {
	raw := strings.Split(body, "\n")
	out := make([]string, 0, len(raw))
	for _, l := range raw {
		s := strings.TrimSpace(l)
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") || strings.HasPrefix(s, "//") {
			continue
		}
		out = append(out, s)
	}
	return out
}

func formatInlineRule(inline, group string) string {
	upper := strings.ToUpper(inline)
	if upper == "FINAL" || upper == "MATCH" {
		return "MATCH," + group
	}
	return formatClashRule(inline, group)
}

var supportedClashRuleTypes = map[string]bool{
	"DOMAIN":         true,
	"DOMAIN-SUFFIX":  true,
	"DOMAIN-KEYWORD": true,
	"IP-CIDR":        true,
	"IP-CIDR6":       true,
	"GEOIP":          true,
	"DST-PORT":       true,
	"SRC-IP-CIDR":    true,
	"PROCESS-NAME":   true,
}

func formatClashRule(ruleLine, group string) string {
	parts := strings.Split(ruleLine, ",")
	if len(parts) < 2 {
		return ""
	}
	rType := strings.ToUpper(strings.TrimSpace(parts[0]))
	if !supportedClashRuleTypes[rType] {
		return ""
	}
	target := strings.TrimSpace(parts[1])
	if target == "" {
		return ""
	}
	// 保留 no-resolve 参数
	if len(parts) >= 3 && strings.EqualFold(strings.TrimSpace(parts[2]), "no-resolve") {
		return fmt.Sprintf("%s,%s,%s,no-resolve", rType, target, group)
	}
	return fmt.Sprintf("%s,%s,%s", rType, target, group)
}

// buildProxyGroups 将 ACLGroupDef 与真实节点名称列表结合生成 clashProxyGroup
func buildProxyGroups(defs []ACLGroupDef, nodeNames []string) []clashProxyGroup {
	groups := make([]clashProxyGroup, 0, len(defs))
	for _, d := range defs {
		proxies := make([]string, 0, len(d.Refs)+len(nodeNames))
		seen := make(map[string]bool)
		addProxy := func(name string) {
			if name != "" && !seen[name] {
				seen[name] = true
				proxies = append(proxies, name)
			}
		}

		for _, ref := range d.Refs {
			if strings.HasPrefix(ref, "[]") {
				addProxy(strings.TrimPrefix(ref, "[]"))
				continue
			}
			// 正则匹配节点名称
			re, err := regexp.Compile(ref)
			if err != nil {
				continue
			}
			for _, n := range nodeNames {
				if re.MatchString(n) {
					addProxy(n)
				}
			}
		}

		// 确保策略组不为空（避免 Clash 校验报错）
		if len(proxies) == 0 {
			if len(nodeNames) > 0 {
				for _, n := range nodeNames {
					addProxy(n)
				}
			} else {
				addProxy("DIRECT")
			}
		}

		groups = append(groups, clashProxyGroup{
			Name:      d.Name,
			Type:      d.Type,
			Proxies:   proxies,
			URL:       d.URL,
			Interval:  d.Interval,
			Tolerance: d.Tolerance,
		})
	}
	return groups
}

// fallbackBundle 内置离线兜底 ACL4SSR 精简规则（在未同步 GitHub 或网络受限时使用）
func fallbackBundle(tpl string) ACLBundle {
	groups := []ACLGroupDef{
		{Name: "🚀 节点选择", Type: "select", Refs: []string{"[]♻️ 自动选择", "[]DIRECT", ".*"}},
		{Name: "♻️ 自动选择", Type: "url-test", Refs: []string{".*"}, URL: "http://www.gstatic.com/generate_204", Interval: 300, Tolerance: 50},
		{Name: "🌍 国外媒体", Type: "select", Refs: []string{"[]🚀 节点选择", "[]♻️ 自动选择", ".*"}},
		{Name: "💬 OpenAI", Type: "select", Refs: []string{"[]🚀 节点选择", ".*"}},
		{Name: "📲 电报信息", Type: "select", Refs: []string{"[]🚀 节点选择", "[]DIRECT"}},
		{Name: "Ⓜ️ 微软服务", Type: "select", Refs: []string{"[]DIRECT", "[]🚀 节点选择"}},
		{Name: "🍎 苹果服务", Type: "select", Refs: []string{"[]DIRECT", "[]🚀 节点选择"}},
		{Name: "🎯 全球直连", Type: "select", Refs: []string{"[]DIRECT", "[]🚀 节点选择"}},
		{Name: "🛑 全球拦截", Type: "select", Refs: []string{"[]REJECT", "[]DIRECT"}},
		{Name: "🐟 漏网之鱼", Type: "select", Refs: []string{"[]🚀 节点选择", "[]DIRECT"}},
	}

	if tpl == TemplateACLNoAuto {
		groups = []ACLGroupDef{
			{Name: "🚀 节点选择", Type: "select", Refs: []string{".*", "[]DIRECT"}},
			{Name: "🌍 国外媒体", Type: "select", Refs: []string{"[]🚀 节点选择", ".*"}},
			{Name: "💬 OpenAI", Type: "select", Refs: []string{"[]🚀 节点选择", ".*"}},
			{Name: "📲 电报信息", Type: "select", Refs: []string{"[]🚀 节点选择", "[]DIRECT"}},
			{Name: "Ⓜ️ 微软服务", Type: "select", Refs: []string{"[]DIRECT", "[]🚀 节点选择"}},
			{Name: "🍎 苹果服务", Type: "select", Refs: []string{"[]DIRECT", "[]🚀 节点选择"}},
			{Name: "🎯 全球直连", Type: "select", Refs: []string{"[]DIRECT", "[]🚀 节点选择"}},
			{Name: "🛑 全球拦截", Type: "select", Refs: []string{"[]REJECT", "[]DIRECT"}},
			{Name: "🐟 漏网之鱼", Type: "select", Refs: []string{"[]🚀 节点选择", "[]DIRECT"}},
		}
	}

	rules := []string{
		"DOMAIN-SUFFIX,acl4.ssr,🎯 全球直连",
		"DOMAIN-SUFFIX,localhost,🎯 全球直连",
		"IP-CIDR,127.0.0.0/8,🎯 全球直连,no-resolve",
		"IP-CIDR,172.16.0.0/12,🎯 全球直连,no-resolve",
		"IP-CIDR,192.168.0.0/16,🎯 全球直连,no-resolve",
		"IP-CIDR,10.0.0.0/8,🎯 全球直连,no-resolve",
		"DOMAIN-SUFFIX,openai.com,💬 OpenAI",
		"DOMAIN-SUFFIX,chatgpt.com,💬 OpenAI",
		"DOMAIN-SUFFIX,anthropic.com,💬 OpenAI",
		"DOMAIN-SUFFIX,claude.ai,💬 OpenAI",
		"DOMAIN-SUFFIX,gemini.google.com,💬 OpenAI",
		"DOMAIN-SUFFIX,t.me,📲 电报信息",
		"DOMAIN-SUFFIX,tdesktop.com,📲 电报信息",
		"DOMAIN-SUFFIX,telegram.org,📲 电报信息",
		"IP-CIDR,91.108.4.0/22,📲 电报信息,no-resolve",
		"IP-CIDR,149.154.160.0/20,📲 电报信息,no-resolve",
		"DOMAIN-SUFFIX,youtube.com,🌍 国外媒体",
		"DOMAIN-SUFFIX,googlevideo.com,🌍 国外媒体",
		"DOMAIN-SUFFIX,netflix.com,🌍 国外媒体",
		"DOMAIN-SUFFIX,spotify.com,🌍 国外媒体",
		"DOMAIN-SUFFIX,microsoft.com,Ⓜ️ 微软服务",
		"DOMAIN-SUFFIX,live.com,Ⓜ️ 微软服务",
		"DOMAIN-SUFFIX,apple.com,🍎 苹果服务",
		"DOMAIN-SUFFIX,icloud.com,🍎 苹果服务",
		"DOMAIN-SUFFIX,cn,🎯 全球直连",
		"DOMAIN-SUFFIX,qq.com,🎯 全球直连",
		"DOMAIN-SUFFIX,taobao.com,🎯 全球直连",
		"DOMAIN-SUFFIX,baidu.com,🎯 全球直连",
		"DOMAIN-SUFFIX,bilibili.com,🎯 全球直连",
		"GEOIP,CN,🎯 全球直连",
		"MATCH,🐟 漏网之鱼",
	}

	return ACLBundle{
		Template: tpl,
		Groups:   groups,
		Rules:    rules,
	}
}
