package controller

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"trojan/core"
	"trojan/trojan"
	"trojan/web/sub"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// UserList 鑾峰彇鐢ㄦ埛鍒楄〃
func UserList(requestUser string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	mysql := core.GetMysql()
	userList, err := mysql.GetData()
	if err != nil {
		responseBody.Msg = err.Error()
		return &responseBody
	}
	if requestUser != "admin" {
		findUser := false
		for _, user := range userList {
			if user.Username == requestUser {
				userList = []*core.User{user}
				findUser = true
				break
			}
		}
		if !findUser {
			userList = []*core.User{}
		}
	}
	domain, port := trojan.GetDomainAndPort()
	camoDomain, _ := core.GetValue("camouflage_domain")
	if camoDomain != "" {
		domain = camoDomain
	}

	// 直接从内存中的 ActiveConns 获取当前在线用户名列表（Username 来自密码哈希反查，不受 Nginx 反代 127.0.0.1 影响）
	core.ActiveConnsMu.RLock()
	onlineUserMap := make(map[string]bool)
	for _, conn := range core.ActiveConns {
		if conn.Username != "" && conn.Username != "unknown" {
			onlineUserMap[conn.Username] = true
		}
	}
	core.ActiveConnsMu.RUnlock()
	onlineUsers := make([]string, 0, len(onlineUserMap))
	for u := range onlineUserMap {
		onlineUsers = append(onlineUsers, u)
	}

	responseBody.Data = map[string]interface{}{
		"domain":      domain,
		"port":        port,
		"userList":    userList,
		"onlineUsers": onlineUsers,
	}
	return &responseBody
}

// PageUserList 鍒嗛〉鏌ヨ鑾峰彇鐢ㄦ埛鍒楄〃
func PageUserList(curPage int, pageSize int) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	mysql := core.GetMysql()
	pageData, err := mysql.PageList(curPage, pageSize)
	if err != nil {
		responseBody.Msg = err.Error()
		return &responseBody
	}
	domain, port := trojan.GetDomainAndPort()
	camoDomain, _ := core.GetValue("camouflage_domain")
	if camoDomain != "" {
		domain = camoDomain
	}
	responseBody.Data = map[string]interface{}{
		"domain":   domain,
		"port":     port,
		"pageData": pageData,
	}
	return &responseBody
}

// CreateUser 鍒涘缓鐢ㄦ埛
func CreateUser(username string, password string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	if username == "admin" {
		responseBody.Msg = "涓嶈兘鍒涘缓鐢ㄦ埛鍚嶄负admin鐨勭敤鎴?"
		return &responseBody
	}
	mysql := core.GetMysql()
	if user := mysql.GetUserByName(username); user != nil {
		responseBody.Msg = "宸插瓨鍦ㄧ敤鎴峰悕涓? " + username + " 鐨勭敤鎴?"
		return &responseBody
	}
	pass, err := base64.StdEncoding.DecodeString(password)
	if err != nil {
		responseBody.Msg = "Base64瑙ｇ爜澶辫触: " + err.Error()
		return &responseBody
	}
	if user := mysql.GetUserByPass(password); user != nil {
		responseBody.Msg = "宸插瓨鍦ㄥ瘑鐮佷负: " + string(pass) + " 鐨勭敤鎴?"
		return &responseBody
	}
	if err := mysql.CreateUser(username, password, string(pass)); err != nil {
		responseBody.Msg = err.Error()
	} else {
		core.ClearUserCache()
	}
	return &responseBody
}

// UpdateUser 鏇存柊鐢ㄦ埛
func UpdateUser(id uint, username string, password string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	if username == "admin" {
		responseBody.Msg = "涓嶈兘鏇存敼鐢ㄦ埛鍚嶄负admin鐨勭敤鎴?"
		return &responseBody
	}
	mysql := core.GetMysql()
	userList, err := mysql.GetData(strconv.Itoa(int(id)))
	if err != nil {
		responseBody.Msg = err.Error()
		return &responseBody
	}
	if userList[0].Username != username {
		if user := mysql.GetUserByName(username); user != nil {
			responseBody.Msg = "宸插瓨鍦ㄧ敤鎴峰悕涓? " + username + " 鐨勭敤鎴?"
			return &responseBody
		}
	}
	pass, err := base64.StdEncoding.DecodeString(password)
	if err != nil {
		responseBody.Msg = "Base64瑙ｇ爜澶辫触: " + err.Error()
		return &responseBody
	}
	if userList[0].Password != password {
		if user := mysql.GetUserByPass(password); user != nil {
			responseBody.Msg = "宸插瓨鍦ㄥ瘑鐮佷负: " + string(pass) + " 鐨勭敤鎴?"
			return &responseBody
		}
	}
	if err := mysql.UpdateUser(id, username, password, string(pass)); err != nil {
		responseBody.Msg = err.Error()
	} else {
		core.ClearUserCache()
	}
	return &responseBody
}

// DelUser 鍒犻櫎鐢ㄦ埛
func DelUser(id uint) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	mysql := core.GetMysql()
	if err := mysql.DeleteUser(id); err != nil {
		responseBody.Msg = err.Error()
	} else {
		core.ClearUserCache()
		trojan.Restart()
	}
	return &responseBody
}

// SetExpire 璁剧疆鐢ㄦ埛杩囨湡
func SetExpire(id uint, useDays uint) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	mysql := core.GetMysql()
	if err := mysql.SetExpire(id, useDays); err != nil {
		responseBody.Msg = err.Error()
	}
	return &responseBody
}

// CancelExpire 鍙栨秷璁剧疆鐢ㄦ埛杩囨湡
func CancelExpire(id uint) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	mysql := core.GetMysql()
	if err := mysql.CancelExpire(id); err != nil {
		responseBody.Msg = err.Error()
	}
	return &responseBody
}

func decodeSubToken(token string) ([]byte, error) {
	// URL Query 解码会把未转义的 '+' 变成空格，还原后再尝试多种 Base64 编码
	normalized := strings.ReplaceAll(strings.TrimSpace(token), " ", "+")
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	var lastErr error
	for _, enc := range encodings {
		if b, err := enc.DecodeString(normalized); err == nil {
			return b, nil
		} else {
			lastErr = err
		}
	}
	return nil, lastErr
}

// ClashSubInfo 获取clash订阅/通用订阅信息
func ClashSubInfo(c *gin.Context) {
	token := c.Query("token")
	if token == "" {
		c.String(200, "token is null")
		return
	}
	decodeByte, err := decodeSubToken(token)
	if err != nil {
		c.String(200, "token is error")
		return
	}
	if !gjson.GetBytes(decodeByte, "user").Exists() || !gjson.GetBytes(decodeByte, "pass").Exists() {
		c.String(200, "token is error")
		return
	}
	username := gjson.GetBytes(decodeByte, "user").String()
	password := gjson.GetBytes(decodeByte, "pass").String()

	mysql := core.GetMysql()
	user := mysql.GetUserByName(username)
	if user != nil {
		pass, _ := base64.StdEncoding.DecodeString(user.Password)
		if password == string(pass) {
			// 璁板綍璁㈤槄鎷夊彇鏃ュ織
			clientIP := c.ClientIP()
			userAgent := c.Request.UserAgent()
			go func() {
				country, region, city, isp := queryGeoIP(clientIP)
				mysql.SaveUserSubLog(username, clientIP, userAgent, country, region, city, isp)
			}()
			userInfo := fmt.Sprintf("upload=%d, download=%d", user.Upload, user.Download)
			if user.Quota != -1 {
				userInfo = fmt.Sprintf("%s, total=%d", userInfo, user.Quota)
			}
			if user.ExpiryDate != "" {
				utc, _ := time.LoadLocation("Asia/Shanghai")
				t, _ := time.ParseInLocation("2006-01-02", user.ExpiryDate, utc)
				userInfo = fmt.Sprintf("%s, expire=%d", userInfo, t.Unix())
			}
			c.Header("subscription-userinfo", userInfo)

			cfg := loadSubConfig()
			if tpl := c.Query("tpl"); tpl != "" {
				cfg.Template = sub.NormalizeTemplate(tpl)
			}
			if udpParam := c.Query("udp"); udpParam != "" {
				cfg.UDP = udpParam == "true" || udpParam == "1"
			}
			if scvParam := c.Query("scv"); scvParam != "" {
				cfg.SkipCertVerify = scvParam == "true" || scvParam == "1"
			}

			nodes := BuildUserNodes(password, cfg)
			target := sub.DetectTarget(c.Query("target"), c.Query("flag"), userAgent)
			if target == sub.TargetBase64 {
				c.Header("content-disposition", fmt.Sprintf("attachment; filename=\"%s.txt\"; filename*=UTF-8''%s", user.Username, url.PathEscape(user.Username+".txt")))
				c.String(200, sub.RenderBase64(nodes))
				return
			}

			yamlOut, err := sub.RenderClashYAML(nodes, cfg, clashRules(), leveldbRuleStore{})
			if err != nil {
				c.String(500, "render clash config error: "+err.Error())
				return
			}
			c.Header("content-disposition", fmt.Sprintf("attachment; filename=\"%s.yaml\"; filename*=UTF-8''%s", user.Username, url.PathEscape(user.Username+".yaml")))
			c.Header("content-type", "application/x-yaml; charset=utf-8")
			c.String(200, yamlOut)
			return
		}
	}
	c.String(200, "token is error")
}

// UserIPStatus 缁撴瀯浣擄紝鐢ㄤ簬杩斿洖鐢ㄦ埛鐨?IP 杩炴帴鐘舵€侊紙鍚紦瀛樼殑 GeoIP 淇℃伅锛?
type UserIPStatus struct {
	IP       string `json:"ip"`
	IsActive bool   `json:"is_active"`
	Country  string `json:"country"`
	Region   string `json:"region"`
	City     string `json:"city"`
	ISP      string `json:"isp"`
	IsBanned bool   `json:"is_banned"`
}

// getActiveClientIPs 从内存活跃连接表 ActiveConns 中获取当前活跃的真实客户端 IP（过滤回环地址）
func getActiveClientIPs() []string {
	core.ActiveConnsMu.RLock()
	defer core.ActiveConnsMu.RUnlock()

	ipMap := make(map[string]bool)
	for _, conn := range core.ActiveConns {
		if conn.ClientIP != "" && conn.ClientIP != "127.0.0.1" && conn.ClientIP != "::1" {
			ipMap[conn.ClientIP] = true
		}
	}

	var ips []string
	for ip := range ipMap {
		ips = append(ips, ip)
	}
	return ips
}

// UserDetail 鑾峰彇鐢ㄦ埛璇︽儏锛堝寘鎷渶杩慖P鍜孴op10缃戠珯锛?
func UserDetail(username string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	mysql := core.GetMysql()
	user := mysql.GetUserByName(username)
	if user == nil {
		responseBody.Msg = "用户不存在"
		return &responseBody
	}

	ipInfos, err := mysql.GetUserIPs(username)
	if err != nil {
		ipInfos = []core.UserIPInfo{}
	}

	activeIPs := getActiveClientIPs()
	activeIPMap := make(map[string]bool)
	for _, ip := range activeIPs {
		activeIPMap[ip] = true
	}

	bannedIPMap := make(map[string]bool)
	db := mysql.GetPool()
	if db != nil {
		rows, err := db.Query("SELECT ip FROM ip_blacklist WHERE expire_at IS NULL OR expire_at > NOW()")
		if err == nil {
			for rows.Next() {
				var ip string
				if err := rows.Scan(&ip); err == nil {
					bannedIPMap[ip] = true
				}
			}
			rows.Close()
		}
	}

	var ipStatusList []UserIPStatus
	for _, info := range ipInfos {
		ipStatusList = append(ipStatusList, UserIPStatus{
			IP:       info.IP,
			IsActive: activeIPMap[info.IP],
			Country:  info.Country,
			Region:   info.Region,
			City:     info.City,
			ISP:      info.ISP,
			IsBanned: bannedIPMap[info.IP],
		})
	}

	domain, port := trojan.GetDomainAndPort()
	camoDomain, _ := core.GetValue("camouflage_domain")
	if camoDomain != "" {
		domain = camoDomain
	}

	responseBody.Data = map[string]interface{}{
		"id":         user.ID,
		"username":   user.Username,
		"password":   user.Password, // 杩斿洖 Base64 缂栫爜鐨勬槑鏂囧瘑鐮佷互鐢熸垚鍒嗕韩璁㈤槄閾炬帴
		"download":   user.Download,
		"upload":     user.Upload,
		"quota":      user.Quota,
		"useDays":    user.UseDays,
		"expiryDate": user.ExpiryDate,
		"ips":        ipStatusList,
		"domains":    []interface{}{},
		"domain":     domain,
		"port":       port,
	}
	return &responseBody
}

// SaveIPGeo 鍓嶇鏌ヨ鍒?GeoIP 鍚庡洖鍐欑紦瀛樺埌鏁版嵁搴?
func SaveIPGeo(username, ip, country, region, city, isp string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	mysql := core.GetMysql()
	if err := mysql.UpdateIPGeo(username, ip, country, region, city, isp); err != nil {
		responseBody.Msg = err.Error()
	}
	return &responseBody
}

// queryGeoIP 浠?Go 鍚庡彴鍙戣捣 GeoIP 鏌ヨ
func queryGeoIP(ip string) (country, region, city, isp string) {
	country, region, city, isp = "unknown", "", "", "unknown"
	if ip == "127.0.0.1" || ip == "::1" || strings.HasPrefix(ip, "192.168.") || strings.HasPrefix(ip, "10.") {
		return "灞€鍩熺綉", "", "", "Local Network"
	}
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://ip-api.com/json/%s?lang=zh-CN", ip))
	if err != nil {
		resp, err = client.Get(fmt.Sprintf("https://ipapi.co/%s/json/", ip))
		if err != nil {
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		var res map[string]interface{}
		json.Unmarshal(body, &res)
		if res != nil {
			if c, ok := res["country_name"].(string); ok { country = c }
			if r, ok := res["region"].(string); ok { region = r }
			if ci, ok := res["city"].(string); ok { city = ci }
			if o, ok := res["org"].(string); ok { isp = o }
		}
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var res map[string]interface{}
	json.Unmarshal(body, &res)
	if res != nil && res["status"] == "success" {
		if c, ok := res["country"].(string); ok { country = c }
		if r, ok := res["regionName"].(string); ok { region = r }
		if ci, ok := res["city"].(string); ok { city = ci }
		if i, ok := res["isp"].(string); ok { isp = i }
	}
	return
}

// getActiveSocketsWithPort 鑾峰彇鎵€鏈夊綋鍓嶆椿璺冪殑杩滅▼ socket 杩炴帴锛堝寘鍚?IP 涓庣鍙ｏ級
func getActiveSocketsWithPort() []string {
	_, port := trojan.GetDomainAndPort()
	cmdStr := fmt.Sprintf("ss -t -H -a sport = :%d", port)
	out, err := exec.Command("bash", "-c", cmdStr).CombinedOutput()
	if err != nil {
		return []string{}
	}

	var ipPorts []string
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 5 {
			peer := fields[4]
			if idx := strings.LastIndex(peer, ":"); idx != -1 {
				ip := peer[:idx]
				ip = strings.Trim(ip, "[]")
				portStr := peer[idx+1:]
				if parsedIP := net.ParseIP(ip); parsedIP != nil {
					normIP := parsedIP.String()
					if ipv4 := parsedIP.To4(); ipv4 != nil {
						normIP = ipv4.String()
					}
					ipPorts = append(ipPorts, normIP+":"+portStr)
				}
			}
		}
	}
	return ipPorts
}

// GetActiveConnections 获取用户的实时活跃连接列表（直接读取内存 ActiveConns）
func GetActiveConnections(username string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	core.ActiveConnsMu.RLock()
	var userConns []core.ActiveConnection
	for _, conn := range core.ActiveConns {
		if conn.Username == username {
			userConns = append(userConns, *conn)
		}
	}
	core.ActiveConnsMu.RUnlock()

	if userConns == nil {
		userConns = []core.ActiveConnection{}
	}

	responseBody.Data = userConns
	return &responseBody
}

// KillActiveConnection 寮鸿鍒囨柇鐢ㄦ埛鐨勬煇涓椿璺冧細璇?
func KillActiveConnection(clientIP string, clientPort string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	if clientIP == "" || clientPort == "" {
		responseBody.Msg = "IP or Port is null"
		return &responseBody
	}

	// 1. 灏濊瘯浣跨敤 ss -K 鐩存帴鏂紑锛堝鏋滃唴鏍告敮鎸侊紝杩欐槸鏈€蹇殑鏂瑰紡锛?
	cmdStr := fmt.Sprintf("ss -K state established dst %s dport = :%s", clientIP, clientPort)
	exec.Command("bash", "-c", cmdStr).Run()

	// 2. 瀵逛簬涓嶆敮鎸?CONFIG_INET_DIAG_DESTROY 鐨勫唴鏍革紝浣跨敤 iptables + conntrack 寮哄埗鏂祦
	inputRule := fmt.Sprintf("/usr/sbin/iptables -I INPUT -p tcp -s %s --sport %s -j REJECT --reject-with tcp-reset", clientIP, clientPort)
	outputRule := fmt.Sprintf("/usr/sbin/iptables -I OUTPUT -p tcp -d %s --dport %s -j REJECT --reject-with tcp-reset", clientIP, clientPort)
	conntrackCmd := fmt.Sprintf("/usr/sbin/conntrack -D -p tcp -s %s --sport %s", clientIP, clientPort)

	exec.Command("bash", "-c", inputRule).Run()
	exec.Command("bash", "-c", outputRule).Run()
	exec.Command("bash", "-c", conntrackCmd).Run()

	// 2绉掑悗鍦ㄥ悗鍙拌嚜鍔ㄦ竻鐞?iptables 瑙勫垯锛岄伩鍏嶅奖鍝嶆柊杩炴帴
	go func() {
		time.Sleep(2 * time.Second)
		cleanInput := fmt.Sprintf("/usr/sbin/iptables -D INPUT -p tcp -s %s --sport %s -j REJECT --reject-with tcp-reset", clientIP, clientPort)
		cleanOutput := fmt.Sprintf("/usr/sbin/iptables -D OUTPUT -p tcp -d %s --dport %s -j REJECT --reject-with tcp-reset", clientIP, clientPort)
		exec.Command("bash", "-c", cleanInput).Run()
		exec.Command("bash", "-c", cleanOutput).Run()
	}()

	// 鎴愬姛鍚庯紝浠庡唴瀛?map 涓垹闄?
	core.ActiveConnsMu.Lock()
	delete(core.ActiveConns, clientIP+":"+clientPort)
	core.ActiveConnsMu.Unlock()

	return &responseBody
}

// KillConnectionsByIP 寮鸿鍒囨柇鏌愪釜 IP 鐨勬墍鏈夋椿璺冧細璇濓紙鏃犻渶绔彛锛岀洿鎺ユ灇涓?ss 褰撳墠鎵€鏈夎繛鎺ワ級
func KillConnectionsByIP(clientIP string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	if clientIP == "" {
		responseBody.Msg = "IP is null"
		return &responseBody
	}

	// 1. 閫氳繃 ss 鏋氫妇璇?IP 鐨勬墍鏈夋椿璺冪鍙?
	_, trojanPort := trojan.GetDomainAndPort()
	cmdStr := fmt.Sprintf("ss -t -H -a sport = :%d dst %s", trojanPort, clientIP)
	out, _ := exec.Command("bash", "-c", cmdStr).CombinedOutput()

	killedCount := 0
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 {
			continue
		}
		peer := fields[4]
		idx := strings.LastIndex(peer, ":")
		if idx == -1 {
			continue
		}
		portStr := peer[idx+1:]
		if portStr == "" || portStr == "*" {
			continue
		}

		// ss -K 鏂紑鍗曚釜杩炴帴锛堝甫绔彛锛?
		ssKill := fmt.Sprintf("ss -K state established dst %s dport = :%s", clientIP, portStr)
		exec.Command("bash", "-c", ssKill).Run()

		// iptables 鏂瑰紡鍏滃簳
		inputRule := fmt.Sprintf("/usr/sbin/iptables -I INPUT -p tcp -s %s --sport %s -j REJECT --reject-with tcp-reset", clientIP, portStr)
		outputRule := fmt.Sprintf("/usr/sbin/iptables -I OUTPUT -p tcp -d %s --dport %s -j REJECT --reject-with tcp-reset", clientIP, portStr)
		conntrackCmd := fmt.Sprintf("/usr/sbin/conntrack -D -p tcp -s %s --sport %s", clientIP, portStr)
		exec.Command("bash", "-c", inputRule).Run()
		exec.Command("bash", "-c", outputRule).Run()
		exec.Command("bash", "-c", conntrackCmd).Run()

		// 2 绉掑悗娓呯悊 iptables 瑙勫垯
		pStr := portStr
		go func() {
			time.Sleep(2 * time.Second)
			cleanIn := fmt.Sprintf("/usr/sbin/iptables -D INPUT -p tcp -s %s --sport %s -j REJECT --reject-with tcp-reset", clientIP, pStr)
			cleanOut := fmt.Sprintf("/usr/sbin/iptables -D OUTPUT -p tcp -d %s --dport %s -j REJECT --reject-with tcp-reset", clientIP, pStr)
			exec.Command("bash", "-c", cleanIn).Run()
			exec.Command("bash", "-c", cleanOut).Run()
		}()

		// 浠庡唴瀛?map 涓垹闄?
		ipPort := clientIP + ":" + portStr
		core.ActiveConnsMu.Lock()
		delete(core.ActiveConns, ipPort)
		core.ActiveConnsMu.Unlock()

		killedCount++
	}

	// 濡傛灉 ss 娌℃壘鍒扮鍙ｏ紙鎸佷箙杩炴帴浣嗘棤瀛愰毀閬擄級锛宖allback锛氱洿鎺ユ寜 IP 鎷掔粷鎵€鏈夋祦閲?
	if killedCount == 0 {
		inputRule := fmt.Sprintf("/usr/sbin/iptables -I INPUT -p tcp -s %s -j REJECT --reject-with tcp-reset", clientIP)
		outputRule := fmt.Sprintf("/usr/sbin/iptables -I OUTPUT -p tcp -d %s -j REJECT --reject-with tcp-reset", clientIP)
		conntrackCmd := fmt.Sprintf("/usr/sbin/conntrack -D -p tcp --src %s", clientIP)
		exec.Command("bash", "-c", inputRule).Run()
		exec.Command("bash", "-c", outputRule).Run()
		exec.Command("bash", "-c", conntrackCmd).Run()

		ip := clientIP
		go func() {
			time.Sleep(3 * time.Second)
			cleanIn := fmt.Sprintf("/usr/sbin/iptables -D INPUT -p tcp -s %s -j REJECT --reject-with tcp-reset", ip)
			cleanOut := fmt.Sprintf("/usr/sbin/iptables -D OUTPUT -p tcp -d %s -j REJECT --reject-with tcp-reset", ip)
			exec.Command("bash", "-c", cleanIn).Run()
			exec.Command("bash", "-c", cleanOut).Run()
		}()
		killedCount = 1 // 琛ㄧず宸叉墽琛屾柇娴佹搷浣?
	}

	responseBody.Data = map[string]interface{}{"killed": killedCount}
	return &responseBody
}

// GetUserTrafficHistory 鑾峰彇鐢ㄦ埛鏈€杩?30 澶╃殑姣忔棩娴侀噺鏁版嵁
func GetUserTrafficHistory(username string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	mysql := core.GetMysql()
	list, err := mysql.GetUserTrafficHistory(username, 30)
	if err != nil {
		responseBody.Msg = err.Error()
		return &responseBody
	}

	if list == nil {
		list = []core.UserTrafficDaily{}
	}

	responseBody.Data = list
	return &responseBody
}

// GetUserSubLogs 鑾峰彇璁㈤槄瀹¤鏃ュ織鍜屽父鐢ㄥ鎴风鍗犳瘮
func GetUserSubLogs(username string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	mysql := core.GetMysql()
	logs, err := mysql.GetUserSubLogs(username, 15)
	if err != nil {
		logs = []core.UserSubLog{}
	}

	allLogs, err := mysql.GetUserSubLogs(username, 100)
	clientStats := make(map[string]int)
	if err == nil {
		for _, logItem := range allLogs {
			ua := strings.ToLower(logItem.UserAgent)
			clientType := "Other"
			if strings.Contains(ua, "clash") {
				clientType = "Clash"
			} else if strings.Contains(ua, "shadowrocket") || strings.Contains(ua, "rocket") {
				clientType = "Shadowrocket"
			} else if strings.Contains(ua, "sing-box") {
				clientType = "Sing-Box"
			} else if strings.Contains(ua, "surge") {
				clientType = "Surge"
			} else if strings.Contains(ua, "quantumult") {
				clientType = "Quantumult X"
			} else if strings.Contains(ua, "mozilla") || strings.Contains(ua, "chrome") || strings.Contains(ua, "safari") {
				clientType = "Browser"
			}
			clientStats[clientType]++
		}
	}

	var suspectAlert bool
	var suspectCount int
	db := mysql.GetPool()
	if db != nil {
		err := db.QueryRow(`
			SELECT COUNT(DISTINCT client_ip) FROM user_sub_logs 
			WHERE username = ? AND accessed_at >= NOW() - INTERVAL 1 DAY
		`, username).Scan(&suspectCount)
		if err == nil && suspectCount >= 3 {
			suspectAlert = true
		}
	}

	if logs == nil {
		logs = []core.UserSubLog{}
	}

	responseBody.Data = map[string]interface{}{
		"logs":         logs,
		"clientStats":  clientStats,
		"suspectAlert": suspectAlert,
		"suspectCount": suspectCount,
	}
	return &responseBody
}


// IPBlacklistItem represents an item in the IP blacklist
type IPBlacklistItem struct {
	ID        uint    `json:"id"`
	IP        string  `json:"ip"`
	BanType   string  `json:"ban_type"`
	CreatedAt string  `json:"created_at"`
	ExpireAt  *string `json:"expire_at"`
}

// GetIPBlacklist returns all blacklisted IPs
func GetIPBlacklist() *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	mysql := core.GetMysql()
	db := mysql.GetPool()
	if db == nil {
		responseBody.Msg = "db error"
		return &responseBody
	}

	rows, err := db.Query("SELECT id, ip, ban_type, DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s'), DATE_FORMAT(expire_at, '%Y-%m-%d %H:%i:%s') FROM ip_blacklist ORDER BY id DESC")
	if err != nil {
		responseBody.Msg = err.Error()
		return &responseBody
	}
	defer rows.Close()

	list := []IPBlacklistItem{}
	for rows.Next() {
		var item IPBlacklistItem
		var createdAt string
		var expireAt sql.NullString

		err := rows.Scan(&item.ID, &item.IP, &item.BanType, &createdAt, &expireAt)
		if err == nil {
			item.CreatedAt = createdAt
			if expireAt.Valid {
				item.ExpireAt = &expireAt.String
			}
			list = append(list, item)
		} else {
			fmt.Println("[Firewall] GetIPBlacklist scan error:", err)
		}
	}

	responseBody.Data = list
	return &responseBody
}

// BanIP bans a client IP for a specified duration
func BanIP(ip, duration string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	if ip == "" {
		responseBody.Msg = "IP cannot be empty"
		return &responseBody
	}

	mysql := core.GetMysql()
	db := mysql.GetPool()
	if db == nil {
		responseBody.Msg = "db error"
		return &responseBody
	}

	var expireAt *time.Time
	now := time.Now()
	switch duration {
	case "day":
		t := now.AddDate(0, 0, 1)
		expireAt = &t
	case "week":
		t := now.AddDate(0, 0, 7)
		expireAt = &t
	case "month":
		t := now.AddDate(0, 1, 0)
		expireAt = &t
	case "permanent":
		expireAt = nil
	default:
		responseBody.Msg = "invalid duration"
		return &responseBody
	}

	// 1. Write to DB (insert or update)
	var err error
	if expireAt != nil {
		_, err = db.Exec("INSERT INTO ip_blacklist (ip, ban_type, expire_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE ban_type = VALUES(ban_type), expire_at = VALUES(expire_at)", ip, duration, *expireAt)
	} else {
		_, err = db.Exec("INSERT INTO ip_blacklist (ip, ban_type, expire_at) VALUES (?, ?, NULL) ON DUPLICATE KEY UPDATE ban_type = VALUES(ban_type), expire_at = NULL", ip, duration)
	}

	if err != nil {
		responseBody.Msg = err.Error()
		return &responseBody
	}

	// 2. Call firewall block. Unblock first to clean up duplicate rules.
	core.UnblockIP(ip)
	if err := core.BlockIP(ip); err != nil {
		responseBody.Msg = "Failed to apply firewall rule: " + err.Error()
		return &responseBody
	}

	// 3. Force kill active connections from this IP immediately
	KillConnectionsByIP(ip)

	return &responseBody
}

// UnbanIP unbans a client IP
func UnbanIP(ip string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	if ip == "" {
		responseBody.Msg = "IP cannot be empty"
		return &responseBody
	}

	mysql := core.GetMysql()
	db := mysql.GetPool()
	if db == nil {
		responseBody.Msg = "db error"
		return &responseBody
	}

	// 1. Delete from DB
	_, err := db.Exec("DELETE FROM ip_blacklist WHERE ip = ?", ip)
	if err != nil {
		responseBody.Msg = err.Error()
		return &responseBody
	}

	// 2. Call firewall unblock
	if err := core.UnblockIP(ip); err != nil {
		responseBody.Msg = "Failed to remove firewall rule: " + err.Error()
		return &responseBody
	}

	return &responseBody
}

// sanitizeString removes control characters that may break frontend rendering (e.g. Echarts eval)
func sanitizeString(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\ufffd", "?")
	s = strings.ReplaceAll(s, "\"", "")
	s = strings.ReplaceAll(s, "'", "")
	s = strings.ReplaceAll(s, "`", "")
	s = strings.ReplaceAll(s, "\\", "")
	return s
}
