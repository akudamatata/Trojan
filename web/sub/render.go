package sub

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"

	"gopkg.in/yaml.v3"
)

// RenderBase64 将多个 Trojan 节点渲染为通用 Base64 订阅内容（兼容 Shadowrocket / v2rayN / v2rayNG）
func RenderBase64(nodes []TrojanNode) string {
	lines := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if n.Server == "" || n.Port <= 0 {
			continue
		}
		val := url.Values{}
		if n.SNI != "" {
			val.Set("sni", n.SNI)
		}
		if n.SkipCertVerify {
			val.Set("allowInsecure", "1")
		}
		if n.WS {
			val.Set("type", "ws")
			if n.WSPath != "" {
				val.Set("path", n.WSPath)
			}
			if n.WSHost != "" {
				val.Set("host", n.WSHost)
			}
		}
		nodeName := n.Name
		if nodeName == "" {
			nodeName = fmt.Sprintf("%s:%d", n.Server, n.Port)
		}
		query := val.Encode()
		var uri string
		if query != "" {
			uri = fmt.Sprintf("trojan://%s@%s:%d?%s#%s",
				url.PathEscape(n.Password), n.Server, n.Port, query, url.PathEscape(nodeName))
		} else {
			uri = fmt.Sprintf("trojan://%s@%s:%d#%s",
				url.PathEscape(n.Password), n.Server, n.Port, url.PathEscape(nodeName))
		}
		lines = append(lines, uri)
	}
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	return base64.StdEncoding.EncodeToString([]byte(content))
}

type clashProxy struct {
	Name           string        `yaml:"name"`
	Type           string        `yaml:"type"`
	Server         string        `yaml:"server"`
	Port           int           `yaml:"port"`
	Password       string        `yaml:"password"`
	SNI            string        `yaml:"sni,omitempty"`
	UDP            bool          `yaml:"udp,omitempty"`
	SkipCertVerify bool          `yaml:"skip-cert-verify,omitempty"`
	Network        string        `yaml:"network,omitempty"`
	WSOpts         *clashWSOpts  `yaml:"ws-opts,omitempty"`
}

type clashWSOpts struct {
	Path    string            `yaml:"path,omitempty"`
	Headers map[string]string `yaml:"headers,omitempty"`
}

type clashProxyGroup struct {
	Name      string   `yaml:"name"`
	Type      string   `yaml:"type"`
	Proxies   []string `yaml:"proxies"`
	URL       string   `yaml:"url,omitempty"`
	Interval  int      `yaml:"interval,omitempty"`
	Tolerance int      `yaml:"tolerance,omitempty"`
}

type clashConfig struct {
	MixedPort          int               `yaml:"mixed-port"`
	AllowLan           bool              `yaml:"allow-lan"`
	Mode               string            `yaml:"mode"`
	LogLevel           string            `yaml:"log-level"`
	ExternalController string            `yaml:"external-controller,omitempty"`
	DNS                *clashDNS         `yaml:"dns,omitempty"`
	Proxies            []clashProxy      `yaml:"proxies"`
	ProxyGroups        []clashProxyGroup `yaml:"proxy-groups"`
	Rules              []string          `yaml:"rules,omitempty"`
}

type clashDNS struct {
	Enable                bool     `yaml:"enable"`
	EnhancedMode          string   `yaml:"enhanced-mode"`
	FakeIPRange           string   `yaml:"fake-ip-range"`
	DefaultNameserver     []string `yaml:"default-nameserver,omitempty"`
	ProxyServerNameserver []string `yaml:"proxy-server-nameserver,omitempty"`
	Nameserver            []string `yaml:"nameserver"`
	Fallback              []string `yaml:"fallback,omitempty"`
}

// RenderClashYAML 将节点与选定模板渲染为 Clash / Mihomo (Clash Verge) 兼容的完整 YAML
func RenderClashYAML(nodes []TrojanNode, cfg SubConfig, customRules string, store RuleStore) (string, error) {
	proxies := make([]clashProxy, 0, len(nodes))
	nodeNames := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if n.Server == "" || n.Port <= 0 {
			continue
		}
		name := n.Name
		if name == "" {
			name = fmt.Sprintf("%s:%d", n.Server, n.Port)
		}
		p := clashProxy{
			Name:           name,
			Type:           "trojan",
			Server:         n.Server,
			Port:           n.Port,
			Password:       n.Password,
			SNI:            n.SNI,
			UDP:            n.UDP,
			SkipCertVerify: n.SkipCertVerify,
		}
		if n.WS {
			p.Network = "ws"
			ws := &clashWSOpts{Path: n.WSPath}
			if n.WSHost != "" {
				ws.Headers = map[string]string{"Host": n.WSHost}
			}
			p.WSOpts = ws
		}
		proxies = append(proxies, p)
		nodeNames = append(nodeNames, name)
	}

	tpl := NormalizeTemplate(cfg.Template)
	if tpl == TemplateCustom {
		doc := clashConfig{
			MixedPort: 7890,
			AllowLan:  false,
			Mode:      "rule",
			LogLevel:  "info",
			Proxies:   proxies,
			ProxyGroups: []clashProxyGroup{
				{
					Name:    "PROXY",
					Type:    "select",
					Proxies: append([]string{}, nodeNames...),
				},
			},
		}
		head, err := yaml.Marshal(&doc)
		if err != nil {
			return "", err
		}
		trimmed := strings.TrimSpace(customRules)
		if trimmed == "" {
			return string(head), nil
		}
		return string(head) + "\n" + trimmed + "\n", nil
	}

	// 加载 ACL4SSR 规则集（优先缓存，无缓存时使用内置兜底规则）
	bundle := LoadTemplateBundle(tpl, store)
	groups := buildProxyGroups(bundle.Groups, nodeNames)

	doc := clashConfig{
		MixedPort: 7890,
		AllowLan:  false,
		Mode:      "rule",
		LogLevel:  "info",
		DNS: &clashDNS{
			Enable:                true,
			EnhancedMode:          "fake-ip",
			FakeIPRange:           "198.18.0.1/16",
			DefaultNameserver:     []string{"223.5.5.5", "119.29.29.29"},
			ProxyServerNameserver: []string{"223.5.5.5", "119.29.29.29"},
			Nameserver:            []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"},
			Fallback:              []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"},
		},
		Proxies:     proxies,
		ProxyGroups: groups,
		Rules:       bundle.Rules,
	}

	out, err := yaml.Marshal(&doc)
	if err != nil {
		return "", err
	}
	return string(out), nil
}
