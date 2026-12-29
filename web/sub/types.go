package sub

import "strings"

// TargetType 订阅输出目标类型
type TargetType string

const (
	TargetClash  TargetType = "clash"
	TargetBase64 TargetType = "base64"
)

// TemplatePreset 预设规则模板名称
const (
	TemplateACLOnline  = "acl_online"
	TemplateACLNoAuto  = "acl_noauto"
	TemplateACLAdblock = "acl_adblock"
	TemplateACLMini    = "acl_mini"
	TemplateCustom     = "custom"
)

// TrojanNode 统一的 Trojan 节点模型
type TrojanNode struct {
	Name           string `json:"name"`
	Server         string `json:"server"`
	Port           int    `json:"port"`
	Password       string `json:"password"`
	SNI            string `json:"sni,omitempty"`
	UDP            bool   `json:"udp"`
	SkipCertVerify bool   `json:"skip_cert_verify"`
	WS             bool   `json:"ws"`
	WSPath         string `json:"ws_path,omitempty"`
	WSHost         string `json:"ws_host,omitempty"`
}

// ExtraDomain 额外订阅域名配置（复用面板用户账密）
type ExtraDomain struct {
	Domain  string `json:"domain"`
	Port    int    `json:"port"`    // 0 表示复用面板当前端口
	Remark  string `json:"remark"`  // 节点名称/备注
	SNI     string `json:"sni"`     // 可选，留空则默认使用 Domain
	Enabled bool   `json:"enabled"` // 是否启用该域名参与订阅生成
}

// SubConfig 系统级订阅转换默认配置
type SubConfig struct {
	Template       string `json:"template"`         // 默认规则模板: acl_noauto / acl_online / acl_adblock / acl_mini / custom
	UDP            bool   `json:"udp"`              // 默认是否开启 UDP
	SkipCertVerify bool   `json:"skip_cert_verify"` // 默认是否跳过证书校验
	GithubProxy    string `json:"github_proxy"`     // 可选 GitHub 加速前缀 (例如 https://ghproxy.net/)
	LastSyncTime   string `json:"last_sync_time"`   // 最近一次 ACL4SSR 同步时间
	LastSyncError  string `json:"last_sync_error"`  // 最近一次同步错误信息
}

// DefaultSubConfig 返回默认订阅配置
func DefaultSubConfig() SubConfig {
	return SubConfig{
		Template:       TemplateACLNoAuto,
		UDP:            true,
		SkipCertVerify: false,
	}
}

// NormalizeTemplate 规范化模板名称，未知值回退为默认值
func NormalizeTemplate(tpl string) string {
	switch strings.ToLower(strings.TrimSpace(tpl)) {
	case TemplateACLOnline, "online":
		return TemplateACLOnline
	case TemplateACLNoAuto, "noauto":
		return TemplateACLNoAuto
	case TemplateACLAdblock, "adblock":
		return TemplateACLAdblock
	case TemplateACLMini, "mini":
		return TemplateACLMini
	case TemplateCustom:
		return TemplateCustom
	default:
		return TemplateACLNoAuto
	}
}

// DetectTarget 根据显式参数 (target / flag) 与 User-Agent 自动识别目标格式
func DetectTarget(target, flag, userAgent string) TargetType {
	explicit := strings.ToLower(strings.TrimSpace(target))
	if explicit == "" {
		explicit = strings.ToLower(strings.TrimSpace(flag))
	}

	switch explicit {
	case "clash", "mihomo", "clash-verge":
		return TargetClash
	case "shadowrocket", "rocket", "universal", "base64", "v2ray", "v2rayn", "v2rayng":
		return TargetBase64
	}

	ua := strings.ToLower(userAgent)
	switch {
	case strings.Contains(ua, "clash"),
		strings.Contains(ua, "mihomo"),
		strings.Contains(ua, "stash"):
		return TargetClash
	case strings.Contains(ua, "shadowrocket"),
		strings.Contains(ua, "v2ray"),
		strings.Contains(ua, "nekobox"),
		strings.Contains(ua, "nekoray"),
		strings.Contains(ua, "karing"):
		return TargetBase64
	default:
		return TargetClash
	}
}
