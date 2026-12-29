package controller

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"trojan/core"
	"trojan/trojan"
	"trojan/web/sub"

	"github.com/tidwall/gjson"
)

const (
	subConfigKey  = "sub_config"
	subDomainsKey = "sub_domains"
)

type leveldbRuleStore struct{}

func (leveldbRuleStore) Get(key string) (string, error) {
	return core.GetValue(key)
}

func (leveldbRuleStore) Set(key, val string) error {
	return core.SetValue(key, val)
}

func loadSubConfig() sub.SubConfig {
	cfg := sub.DefaultSubConfig()
	raw, err := core.GetValue(subConfigKey)
	if err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	cfg.Template = sub.NormalizeTemplate(cfg.Template)
	return cfg
}

func saveSubConfig(cfg sub.SubConfig) error {
	cfg.Template = sub.NormalizeTemplate(cfg.Template)
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return core.SetValue(subConfigKey, string(data))
}

func loadSubDomains() []sub.ExtraDomain {
	raw, err := core.GetValue(subDomainsKey)
	if err != nil || raw == "" {
		return []sub.ExtraDomain{}
	}
	var list []sub.ExtraDomain
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return []sub.ExtraDomain{}
	}
	return list
}

func saveSubDomains(list []sub.ExtraDomain) error {
	cleaned := make([]sub.ExtraDomain, 0, len(list))
	for _, item := range list {
		item.Domain = strings.TrimSpace(item.Domain)
		item.Remark = strings.TrimSpace(item.Remark)
		item.SNI = strings.TrimSpace(item.SNI)
		if item.Domain == "" {
			continue
		}
		if item.Port < 0 || item.Port > 65535 {
			item.Port = 0
		}
		cleaned = append(cleaned, item)
	}
	data, err := json.Marshal(cleaned)
	if err != nil {
		return err
	}
	return core.SetValue(subDomainsKey, string(data))
}

// GetSubConfig 获取系统订阅默认配置与可用预设列表
func GetSubConfig() *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	cfg := loadSubConfig()
	responseBody.Data = map[string]interface{}{
		"config":  cfg,
		"presets": sub.PresetOptions(),
	}
	return &responseBody
}

// SetSubConfig 保存系统订阅默认配置
func SetSubConfig(cfg sub.SubConfig) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	// 保留上次同步状态字段
	prev := loadSubConfig()
	cfg.LastSyncTime = prev.LastSyncTime
	cfg.LastSyncError = prev.LastSyncError

	if err := saveSubConfig(cfg); err != nil {
		responseBody.Msg = err.Error()
		return &responseBody
	}
	responseBody.Data = loadSubConfig()
	return &responseBody
}

// SyncSubRules 手动触发同步 GitHub ACL4SSR 最新规则集到本地缓存
func SyncSubRules() *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	cfg := loadSubConfig()
	err := sub.SyncAllPresets(cfg.GithubProxy, leveldbRuleStore{})
	cfg.LastSyncTime = time.Now().Format("2006-01-02 15:04:05")
	if err != nil {
		cfg.LastSyncError = err.Error()
		_ = saveSubConfig(cfg)
		responseBody.Msg = "部分或全部规则同步失败: " + err.Error()
		responseBody.Data = cfg
		return &responseBody
	}
	cfg.LastSyncError = ""
	_ = saveSubConfig(cfg)
	responseBody.Data = cfg
	return &responseBody
}

// GetSubDomains 获取系统额外订阅域名列表（附带当前主域名信息供前端展示）
func GetSubDomains() *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	domain, port := trojan.GetDomainAndPort()
	camoDomain, _ := core.GetValue("camouflage_domain")
	primaryDomain := domain
	if camoDomain != "" {
		primaryDomain = camoDomain
	}

	responseBody.Data = map[string]interface{}{
		"primary_domain": primaryDomain,
		"primary_port":   port,
		"domains":        loadSubDomains(),
	}
	return &responseBody
}

// SetSubDomains 保存系统额外订阅域名列表
func SetSubDomains(list []sub.ExtraDomain) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	if err := saveSubDomains(list); err != nil {
		responseBody.Msg = err.Error()
		return &responseBody
	}
	responseBody.Data = loadSubDomains()
	return &responseBody
}

// BuildUserNodes 根据当前面板配置与额外域名列表组装用户所有 Trojan 节点
func BuildUserNodes(password string, cfg sub.SubConfig) []sub.TrojanNode {
	domain, port := trojan.GetDomainAndPort()
	camoDomain, _ := core.GetValue("camouflage_domain")
	targetDomain := domain
	if camoDomain != "" {
		targetDomain = camoDomain
	}

	configData := string(core.Load(""))
	wsEnabled := gjson.Get(configData, "websocket").Exists() && gjson.Get(configData, "websocket.enabled").Bool()
	var wsPath, wsHostHeader string
	if wsEnabled {
		wsPath = gjson.Get(configData, "websocket.path").String()
		if gjson.Get(configData, "websocket.host").Exists() {
			wsHostHeader = gjson.Get(configData, "websocket.host").String()
		}
	}

	primarySNI := ""
	if camoDomain == "" {
		primarySNI = domain
	}

	nodes := make([]sub.TrojanNode, 0, 4)
	usedNames := make(map[string]int)
	uniqueName := func(base string) string {
		if count, exists := usedNames[base]; exists {
			usedNames[base] = count + 1
			return fmt.Sprintf("%s (%d)", base, count+1)
		}
		usedNames[base] = 1
		return base
	}

	if targetDomain != "" && port > 0 {
		nodes = append(nodes, sub.TrojanNode{
			Name:           uniqueName(fmt.Sprintf("%s:%d", targetDomain, port)),
			Server:         targetDomain,
			Port:           port,
			Password:       password,
			SNI:            primarySNI,
			UDP:            cfg.UDP,
			SkipCertVerify: cfg.SkipCertVerify,
			WS:             wsEnabled,
			WSPath:         wsPath,
			WSHost:         wsHostHeader,
		})
	}

	for _, extra := range loadSubDomains() {
		if !extra.Enabled || extra.Domain == "" {
			continue
		}
		nodePort := extra.Port
		if nodePort <= 0 {
			nodePort = port
		}
		nodeSNI := extra.SNI
		if nodeSNI == "" {
			nodeSNI = extra.Domain
		}
		nodeName := extra.Remark
		if nodeName == "" {
			nodeName = fmt.Sprintf("%s:%d", extra.Domain, nodePort)
		}
		nodes = append(nodes, sub.TrojanNode{
			Name:           uniqueName(nodeName),
			Server:         extra.Domain,
			Port:           nodePort,
			Password:       password,
			SNI:            nodeSNI,
			UDP:            cfg.UDP,
			SkipCertVerify: cfg.SkipCertVerify,
			WS:             wsEnabled,
			WSPath:         wsPath,
			WSHost:         wsHostHeader,
		})
	}

	return nodes
}
