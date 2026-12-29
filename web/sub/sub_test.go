package sub

import (
	"encoding/base64"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type memStore struct {
	data map[string]string
}

func newMemStore() *memStore {
	return &memStore{data: make(map[string]string)}
}

func (m *memStore) Get(key string) (string, error) {
	return m.data[key], nil
}

func (m *memStore) Set(key, val string) error {
	m.data[key] = val
	return nil
}

func TestDetectTarget(t *testing.T) {
	cases := []struct {
		target string
		flag   string
		ua     string
		want   TargetType
	}{
		{"", "shadowrocket", "Clash-Verge/1.5.0", TargetBase64},
		{"clash", "", "v2rayN/6.0", TargetClash},
		{"", "universal", "", TargetBase64},
		{"", "", "clash-verge/v1.7.7 mihomo/1.18.0", TargetClash},
		{"", "", "Shadowrocket/2090 CFNetwork/1490", TargetBase64},
		{"", "", "v2rayNG/1.8.19", TargetBase64},
		{"", "", "Mozilla/5.0", TargetClash},
	}

	for _, tc := range cases {
		got := DetectTarget(tc.target, tc.flag, tc.ua)
		if got != tc.want {
			t.Errorf("DetectTarget(%q, %q, %q) = %s, want %s", tc.target, tc.flag, tc.ua, got, tc.want)
		}
	}
}

func TestRenderBase64MultiDomain(t *testing.T) {
	nodes := []TrojanNode{
		{
			Name:     "主节点",
			Server:   "main.example.com",
			Port:     443,
			Password: "p@ss:word#1",
			SNI:      "main.example.com",
		},
		{
			Name:           "备用CDN",
			Server:         "cdn.example.com",
			Port:           8443,
			Password:       "p@ss:word#1",
			SNI:            "cdn.example.com",
			SkipCertVerify: true,
			WS:             true,
			WSPath:         "/ws",
			WSHost:         "cdn.example.com",
		},
	}

	encoded := RenderBase64(nodes)
	rawBytes, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawBytes)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d: %q", len(lines), string(rawBytes))
	}
	if !strings.HasPrefix(lines[0], "trojan://p%40ss:word%231@main.example.com:443?") {
		t.Errorf("unexpected line 0: %s", lines[0])
	}
	if !strings.Contains(lines[1], "type=ws") || !strings.Contains(lines[1], "allowInsecure=1") {
		t.Errorf("unexpected line 1: %s", lines[1])
	}
}

func TestRenderClashYAMLAndACL4SSR(t *testing.T) {
	iniSample := `
[custom]
ruleset=🎯 全球直连,[]GEOIP,CN
ruleset=🛑 全球拦截,https://example.com/ban.list
ruleset=🚀 节点选择,https://example.com/proxy.list
ruleset=🐟 漏网之鱼,[]FINAL

custom_proxy_group=🚀 节点选择` + "`select`[]♻️ 自动选择`[]DIRECT`.*" + `
custom_proxy_group=♻️ 自动选择` + "`url-test`.*`http://www.gstatic.com/generate_204`300,,50" + `
custom_proxy_group=🎯 全球直连` + "`select`[]DIRECT`[]🚀 节点选择" + `
custom_proxy_group=🛑 全球拦截` + "`select`[]REJECT`[]DIRECT" + `
custom_proxy_group=🐟 漏网之鱼` + "`select`[]🚀 节点选择`[]DIRECT" + `
`

	store := newMemStore()
	bundle, err := ParseACL4SSRINI(TemplateACLOnline, iniSample, func(u string) ([]string, error) {
		if strings.Contains(u, "ban.list") {
			return []string{"DOMAIN-SUFFIX,doubleclick.net", "USER-AGENT,BadBot*"}, nil
		}
		return []string{"DOMAIN-SUFFIX,google.com", "IP-CIDR,8.8.8.8/32,no-resolve"}, nil
	})
	if err != nil {
		t.Fatalf("ParseACL4SSRINI failed: %v", err)
	}
	if len(bundle.Groups) != 5 {
		t.Fatalf("expected 5 groups, got %d", len(bundle.Groups))
	}
	// USER-AGENT 应被过滤，保留 GEOIP + doubleclick.net + google.com + 8.8.8.8/32 + MATCH
	if len(bundle.Rules) != 5 {
		t.Fatalf("expected 5 rules, got %d: %v", len(bundle.Rules), bundle.Rules)
	}

	nodes := []TrojanNode{
		{Name: "主线路", Server: "a.example.com", Port: 443, Password: "pass:123", SNI: "a.example.com", UDP: true},
		{Name: "备用线路", Server: "b.example.com", Port: 443, Password: "pass:123", SNI: "b.example.com", UDP: true},
	}

	cfg := DefaultSubConfig()
	cfg.Template = TemplateACLNoAuto
	out, err := RenderClashYAML(nodes, cfg, "", store)
	if err != nil {
		t.Fatalf("RenderClashYAML failed: %v", err)
	}

	var parsed clashConfig
	if err := yaml.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("generated YAML is invalid: %v\n%s", err, out)
	}
	if len(parsed.Proxies) != 2 {
		t.Errorf("expected 2 proxies in YAML, got %d", len(parsed.Proxies))
	}
	if len(parsed.ProxyGroups) == 0 || len(parsed.Rules) == 0 {
		t.Errorf("expected non-empty proxy-groups and rules")
	}

	// 验证 custom 模板兼容模式
	cfg.Template = TemplateCustom
	customOut, err := RenderClashYAML(nodes, cfg, "rules:\n  - MATCH,PROXY", store)
	if err != nil {
		t.Fatalf("RenderClashYAML custom failed: %v", err)
	}
	if !strings.Contains(customOut, "MATCH,PROXY") {
		t.Errorf("expected custom rules in output, got:\n%s", customOut)
	}
}
