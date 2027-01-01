package controller

// NET-SERVIC: gestión de usuarios VPN SSH WebSocket desde el panel.
// Los usuarios son cuentas del sistema en el grupo "sshws", sin shell
// (/bin/false), pensadas solo para túnel SSH. Los puertos WebSocket los
// sirve el servicio ssh-ws del servidor: SOLO el puerto manual
// existente que el operador activa/configura en el panel (directo al
// 22, encabezado 101, sin payload; desactivado por defecto). Sin
// puertos fijos y sin opción de agregar puertos.
// Se gestionan reutilizando el comando sshws del servidor, que valida,
// reinicia ssh-ws, verifica el 101 y revierte si falla.
// Solo acepta sesión del panel: ningún token de API puede crear usuarios SSH.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/web/session"

	"github.com/gin-gonic/gin"
)

const sshWsGroup = "sshws"

var sshWsUsernameRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{2,31}$`)

type SshWsController struct {
	BaseController
	settingService     service.SettingService
	xraySettingService service.XraySettingService
	xrayService        service.XrayService
}

func NewSshWsController(g *gin.RouterGroup) *SshWsController {
	a := &SshWsController{}
	a.initRouter(g)
	return a
}

func (a *SshWsController) initRouter(g *gin.RouterGroup) {
	g.Use(a.requirePanelSession)
	g.GET("/list", a.list)
	g.POST("/create", a.create)
	g.POST("/edit", a.edit)
	g.POST("/renew", a.renew)
	g.POST("/password", a.password)
	g.POST("/block", a.block)
	g.POST("/unblock", a.unblock)
	g.POST("/delete", a.delete)
	g.POST("/speed", a.speed)
	g.POST("/traffic-reset", a.trafficReset)
	g.POST("/banner", a.banner)
	g.POST("/banner-enabled", a.bannerEnabled)
	g.POST("/routing", a.routing)
	g.POST("/routing-rules", a.routingRules)
	g.POST("/routing-rules-json", a.routingRulesJSON)
	g.POST("/warp-refresh", a.warpRefresh)
	g.POST("/port", a.port)
	g.POST("/toggle", a.toggle)
	g.POST("/sync-v2", a.syncV2)
}

// requirePanelSession: crear cuentas SSH es demasiado sensible para tokens
// de API (incluso admin); solo la sesión web del operador.
func (a *SshWsController) requirePanelSession(c *gin.Context) {
	if !session.IsLogin(c) {
		pureJsonMsg(c, http.StatusForbidden, false, "Solo con sesión del panel")
		c.Abort()
		return
	}
	c.Next()
}

type sshWsUser struct {
	Username  string  `json:"username"`
	Expiry    string  `json:"expiry"`
	Blocked   bool    `json:"blocked"`
	Online    bool    `json:"online"`
	Expired   bool    `json:"expired"`
	SpeedMbps float64 `json:"speedMbps"`
	MaxConnections int `json:"maxConnections"`
	Tls       bool    `json:"tls"`
	UpBytes   int64   `json:"upBytes"`
	DownBytes int64   `json:"downBytes"`
	Password  string  `json:"password"`
}

type sshWsRequest struct {
	Username string `json:"username" form:"username"`
	Days     int    `json:"days" form:"days"`
	Password string `json:"password" form:"password"`
	Port     int    `json:"port" form:"port"`
	OldPort  int    `json:"oldPort" form:"oldPort"`
	Which    string `json:"which" form:"which"`
	Enabled  *bool    `json:"enabled" form:"enabled"`
	SpeedMbps *float64 `json:"speedMbps" form:"speedMbps"`
	MaxConnections *int `json:"maxConnections" form:"maxConnections"`
	NewUsername string `json:"newUsername" form:"newUsername"`
	EditDays *int     `json:"editDays" form:"editDays"`
	Blocked  *bool    `json:"blocked" form:"blocked"`
	Tls      *bool    `json:"tls" form:"tls"`
	Banner   *string  `json:"banner" form:"banner"`
	Routing  *sshWsRoutingReq `json:"routing"`
	Rules    *string  `json:"rules" form:"rules"`
	// Enrutamiento plano (el panel manda form-encoded):
	Ads            *bool   `json:"ads" form:"ads"`
	Trackers       *bool   `json:"trackers" form:"trackers"`
	Adult          *bool   `json:"adult" form:"adult"`
	Malware        *bool   `json:"malware" form:"malware"`
	Hcaptcha       *bool   `json:"hcaptcha" form:"hcaptcha"`
	Social         *bool   `json:"social" form:"social"`
	Streaming      *bool   `json:"streaming" form:"streaming"`
	Speedtest      *bool   `json:"speedtest" form:"speedtest"`
	P2p            *bool   `json:"p2p" form:"p2p"`
	Private        *bool   `json:"private" form:"private"`
	Warp           *bool   `json:"warp" form:"warp"`
	FakeDns        *bool   `json:"fakeDns" form:"fakeDns"`
	Network        *string `json:"network" form:"network"`
	DomainStrategy *string `json:"domainStrategy" form:"domainStrategy"`
	DnsPreset      *string `json:"dnsPreset" form:"dnsPreset"`
	Dns41          *string `json:"dns4_1" form:"dns4_1"`
	Dns42          *string `json:"dns4_2" form:"dns4_2"`
	Dns61          *string `json:"dns6_1" form:"dns6_1"`
	Dns62          *string `json:"dns6_2" form:"dns6_2"`
	RulesJSON      *string `json:"rulesJson" form:"rulesJson"`
}

type sshWsRoutingReq struct {
	Enabled        *bool   `json:"enabled"`
	Ads            *bool   `json:"ads"`
	Trackers       *bool   `json:"trackers"`
	Adult          *bool   `json:"adult"`
	Malware        *bool   `json:"malware"`
	Hcaptcha       *bool   `json:"hcaptcha"`
	Social         *bool   `json:"social"`
	Streaming      *bool   `json:"streaming"`
	Speedtest      *bool   `json:"speedtest"`
	P2p            *bool   `json:"p2p"`
	Private        *bool   `json:"private"`
	Warp           *bool   `json:"warp"`
	FakeDns        *bool   `json:"fakeDns"`
	Network        *string `json:"network"`
	DomainStrategy *string `json:"domainStrategy"`
	DnsPreset      *string `json:"dnsPreset"`
	Dns41          *string `json:"dns4_1"`
	Dns42          *string `json:"dns4_2"`
	Dns61          *string `json:"dns6_1"`
	Dns62          *string `json:"dns6_2"`
}

type sshWsPortState struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Port    int    `json:"port"`
	Enabled bool   `json:"enabled"`
}

type sshWsV2User struct {
	ClientID int    `json:"client_id"`
	Email    string `json:"email"`
	Username string `json:"username"`
	Password string `json:"password"`
	Enabled  bool   `json:"enabled"`
	Expiry   string `json:"expiry"`
}

func sshWsBind(c *gin.Context) sshWsRequest {
	var req sshWsRequest
	_ = c.ShouldBind(&req)
	if req.Username == "" && req.Port == 0 && req.Which == "" {
		_ = c.ShouldBindJSON(&req)
	}
	req.Username = strings.TrimSpace(strings.ToLower(req.Username))
	req.NewUsername = strings.TrimSpace(strings.ToLower(req.NewUsername))
	return req
}

func sshWsRun(stdin string, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// El servicio del panel corre con ProtectSystem=full (/etc de solo
	// lectura), así que useradd/chpasswd/etc. deben salir del sandbox:
	// se ejecutan en una unidad transitoria con systemd-run, igual que el
	// actualizador del panel. Sin systemd se ejecuta directo.
	var cmd *exec.Cmd
	if systemdRun, err := exec.LookPath("systemd-run"); err == nil {
		unit := fmt.Sprintf("net-servic-sshws-%d", time.Now().UnixNano())
		runArgs := []string{"--unit", unit, "--wait", "--pipe", "--collect", "--quiet", name}
		runArgs = append(runArgs, args...)
		cmd = exec.CommandContext(ctx, systemdRun, runArgs...)
	} else {
		cmd = exec.CommandContext(ctx, name, args...)
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("%s: %s", name, detail)
		}
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func sshWsEnsureGroup() (*user.Group, error) {
	if g, err := user.LookupGroup(sshWsGroup); err == nil {
		return g, nil
	}
	if err := sshWsRun("", "groupadd", "--system", sshWsGroup); err != nil {
		return nil, err
	}
	return user.LookupGroup(sshWsGroup)
}

func sshWsIsMember(username string) bool {
	u, err := user.Lookup(username)
	if err != nil {
		return false
	}
	g, err := user.LookupGroup(sshWsGroup)
	if err != nil {
		return false
	}
	if u.Gid == g.Gid {
		return true
	}
	ids, err := u.GroupIds()
	if err != nil {
		return false
	}
	for _, id := range ids {
		if id == g.Gid {
			return true
		}
	}
	return false
}

func sshWsGenPassword() (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	for i, b := range buf {
		buf[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(buf), nil
}

func sshWsValidPassword(p string) bool {
	return len(p) >= 4 && !strings.ContainsAny(p, ":\n\r")
}

// sshWsShadow devuelve passwordHash y fecha de expiración guardada
// (días desde epoch, -1 si nunca) leyendo /etc/shadow.
func sshWsShadow(username string) (string, int64) {
	data, err := os.ReadFile("/etc/shadow")
	if err != nil {
		return "", -1
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 8 || fields[0] != username {
			continue
		}
		days := int64(-1)
		if fields[7] != "" {
			if n, err := strconv.ParseInt(fields[7], 10, 64); err == nil {
				days = n
			}
		}
		return fields[1], days
	}
	return "", -1
}

// La expiración guardada en shadow corta al inicio (UTC) de esa fecha,
// así que se guarda un día extra y se muestra el último día usable.
func sshWsDisplayExpiry(shadowDays int64) string {
	if shadowDays < 0 {
		return ""
	}
	t := time.Unix((shadowDays-1)*86400, 0).UTC()
	return t.Format("2006-01-02")
}

func sshWsOnlineUids() map[string]bool {
	online := map[string]bool{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return online
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", e.Name(), "status"))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "Uid:") {
				fields := strings.Fields(line)
				if len(fields) > 1 {
					online[fields[1]] = true
				}
				break
			}
		}
	}
	return online
}

// Limitador de velocidad SSH por cliente: /etc/ssh-ws-limits.conf con
// lineas usuario=mbps (0 o ausente = sin limite). Lo aplica el proxy
// ssh-ws de la laptop en subida y bajada; se programa al crear el
// cliente en el panel o despues con el boton Velocidad.
func sshWsSpeedLimits() map[string]float64 {
	limits := map[string]float64{}
	data, err := os.ReadFile("/etc/ssh-ws-limits.conf")
	if err != nil {
		return limits
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			if n, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && n > 0 {
				limits[strings.TrimSpace(k)] = n
			}
		}
	}
	return limits
}

func sshWsValidSpeed(c *gin.Context, mbps float64) bool {
	if mbps < 0 || mbps > 10000 {
		jsonMsg(c, "Velocidad invalida (0 = sin limite, maximo 10000 Mbps)", errors.New("invalid speed"))
		return false
	}
	return true
}

// Tipo TLS por cliente: /etc/ssh-ws-tls.conf con usuario=tls|plain
// (ausente = plain, sin TLS). Se elige al crear el cliente; el mismo
// puerto manual acepta ambos y el proxy corta la conexion si el tipo
// no coincide con el del cliente.
func sshWsTlsTypes() map[string]bool {
	types := map[string]bool{}
	data, err := os.ReadFile("/etc/ssh-ws-tls.conf")
	if err != nil {
		return types
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			types[strings.TrimSpace(k)] = strings.TrimSpace(v) == "tls"
		}
	}
	return types
}

func sshWsSetTls(username string, tls bool) error {
	tipo := "sin-tls"
	if tls {
		tipo = "tls"
	}
	return sshWsRun("", "/usr/local/bin/sshws", "tipo", username, tipo)
}

func sshWsSetSpeed(username string, mbps float64) error {
	return sshWsRun("", "/usr/local/bin/sshws", "velocidad", username,
		strconv.FormatFloat(mbps, 'f', -1, 64))
}

// Limite de conexiones simultaneas SSH por cliente:
// /etc/ssh-ws-connections.conf con lineas usuario=numero (0 o ausente
// = sin limite). Lo aplica el proxy ssh-ws al autenticar: si el
// cliente ya tiene ese numero de conexiones abiertas, la nueva se
// corta. Se programa al crear o editar el cliente en el panel.
func sshWsConnLimits() map[string]int {
	limits := map[string]int{}
	data, err := os.ReadFile("/etc/ssh-ws-connections.conf")
	if err != nil {
		return limits
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				limits[strings.TrimSpace(k)] = n
			}
		}
	}
	return limits
}

func sshWsValidConn(c *gin.Context, n int) bool {
	if n < 0 || n > 100 {
		jsonMsg(c, "Conexiones invalidas (0 = sin limite, maximo 100)", errors.New("invalid connections"))
		return false
	}
	return true
}

func sshWsSetConn(username string, n int) error {
	return sshWsRun("", "/usr/local/bin/sshws", "conexiones", username,
		strconv.Itoa(n))
}


// Contador de trafico SSH por cliente: el proxy ssh-ws de la laptop
// persiste subida/bajada en /var/lib/ssh-ws/traffic.conf
// (usuario=subida,bajada en bytes) y el panel lo muestra por cliente.
func sshWsTraffic() map[string][2]int64 {
	traffic := map[string][2]int64{}
	data, err := os.ReadFile("/var/lib/ssh-ws/traffic.conf")
	if err != nil {
		return traffic
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, vals, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		upStr, downStr, _ := strings.Cut(vals, ",")
		up, errUp := strconv.ParseInt(strings.TrimSpace(upStr), 10, 64)
		down, errDown := strconv.ParseInt(strings.TrimSpace(downStr), 10, 64)
		if errUp == nil && errDown == nil {
			traffic[strings.TrimSpace(name)] = [2]int64{up, down}
		}
	}
	return traffic
}

// Clave actual de cada cliente para el boton Informacion del panel.
// El sistema solo guarda el hash en /etc/shadow, asi que la clave en
// texto vive en /etc/ssh-ws-passwords.conf (solo root, 600), escrita
// por el comando sshws al crear o cambiar la clave. Los clientes
// creados antes de esto no tienen clave guardada hasta cambiarla una
// vez; en ese caso Password va vacio y el panel lo avisa.
func sshWsPasswords() map[string]string {
	passwords := map[string]string{}
	data, err := os.ReadFile("/etc/ssh-ws-passwords.conf")
	if err != nil {
		return passwords
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && v != "" {
			passwords[strings.TrimSpace(k)] = v
		}
	}
	return passwords
}

func sshWsSavePassword(username, password string) {
	if _, err := os.Stat("/usr/local/bin/sshws"); err == nil {
		_ = sshWsRun(password+"\n", "/usr/local/bin/sshws", "clave-guardar", username)
	}
}

func sshWsMovePassword(oldName, newName string) {
	if _, err := os.Stat("/usr/local/bin/sshws"); err == nil {
		_ = sshWsRun("", "/usr/local/bin/sshws", "clave-mover", oldName, newName)
	}
}

func sshWsDeletePassword(username string) {
	if _, err := os.Stat("/usr/local/bin/sshws"); err == nil {
		_ = sshWsRun("", "/usr/local/bin/sshws", "clave-borrar", username)
	}
}

// Banner SSH: texto que la app del cliente muestra al conectar, antes
// de la clave. Vive en /etc/ssh-ws-banner.txt y sshd lo sirve solo al
// grupo sshws (Match Group sshws). Vacio = sin banner. La plantilla
// puede llevar USER, EXP, DAYS, TRF y LIMIT: el servidor los reemplaza
// por los datos de cada cliente (banner dinamico / check user en
// /checkUser del mismo puerto manual activo).
func sshWsBanner() string {
	data, err := os.ReadFile("/etc/ssh-ws-banner.txt")
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(data), "\n")
}

// Interruptor del banner: /etc/ssh-ws-banner.conf ENABLED=1/0.
// Apagado = sin banner al conectar (ni personalizado ni automatico);
// el texto guardado se conserva y el Check User sigue aparte.
// Sin archivo = encendido, como siempre.
func sshWsBannerEnabled() bool {
	data, err := os.ReadFile("/etc/ssh-ws-banner.conf")
	if err != nil {
		return true
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ENABLED=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "ENABLED=")) != "0"
		}
	}
	return true
}

// Enrutamiento SSH: bloquear anuncios/malware, adultos, redes sociales,
// streaming, P2P y reglas personalizadas para los clientes SSH. Lo aplica
// el servicio ssh-routing de la laptop (nftables + proxy transparente);
// la config vive en /etc/ssh-ws-routing.conf, las reglas en
// /etc/ssh-ws-routing-rules.txt y los contadores en
// /var/lib/ssh-ws/routing-stats.json. Se cambia con sshws routing-set /
// routing-rules-set y el servicio recarga solo al cambiar los archivos.
var sshWsRoutingCountsCache struct {
	adsMtime, adultMtime, trackersMtime, malwareMtime time.Time
	ads, adult, trackers, malware                     int
}

func sshWsCountLines(path string, cachedMtime *time.Time, cached *int) int {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	if info.ModTime().Equal(*cachedMtime) {
		return *cached
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n := strings.Count(string(data), "\n")
	*cachedMtime = info.ModTime()
	*cached = n
	return n
}

func sshWsRoutingState() gin.H {
	cfg := map[string]string{}
	if data, err := os.ReadFile("/etc/ssh-ws-routing.conf"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if k, v, ok := strings.Cut(line, "="); ok {
				cfg[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	on := func(key string, def bool) bool {
		if v, ok := cfg[key]; ok {
			return v == "1"
		}
		return def
	}
	str := func(key, def string) string {
		if v, ok := cfg[key]; ok && v != "" {
			return v
		}
		return def
	}
	rules := ""
	if data, err := os.ReadFile("/etc/ssh-ws-routing-rules.txt"); err == nil {
		rules = strings.TrimRight(string(data), "\n")
	}
	visualRules := []gin.H{}
	if data, err := os.ReadFile("/etc/ssh-ws-routing-rules.json"); err == nil {
		var parsed []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Destination string `json:"destination"`
			Output      string `json:"output"`
			Enabled     bool   `json:"enabled"`
		}
		if json.Unmarshal(data, &parsed) == nil {
			for _, r := range parsed {
				visualRules = append(visualRules, gin.H{
					"id": r.ID, "name": r.Name, "destination": r.Destination,
					"output": r.Output, "enabled": r.Enabled,
				})
			}
		}
	}
	var allowed, blocked, warpCount, directCount int64
	lastBlocked := []string{}
	if data, err := os.ReadFile("/var/lib/ssh-ws/routing-stats.json"); err == nil {
		var stats struct {
			Allowed     int64    `json:"allowed"`
			Blocked     int64    `json:"blocked"`
			Warp        int64    `json:"warp"`
			Direct      int64    `json:"direct"`
			LastBlocked []string `json:"last_blocked"`
		}
		if json.Unmarshal(data, &stats) == nil {
			allowed, blocked = stats.Allowed, stats.Blocked
			warpCount, directCount = stats.Warp, stats.Direct
			if stats.LastBlocked != nil {
				lastBlocked = stats.LastBlocked
			}
		}
	}
	active := false
	if conn, err := net.DialTimeout("tcp", "127.0.0.1:18089", 300*time.Millisecond); err == nil {
		active = true
		_ = conn.Close()
	}
	warpActive := false
	if conn, err := net.DialTimeout("tcp", "127.0.0.1:18090", 300*time.Millisecond); err == nil {
		warpActive = true
		_ = conn.Close()
	}
	return gin.H{
		"enabled":        on("enabled", true),
		"network":        str("network", "dual"),
		"domainStrategy": str("domainStrategy", "IPIfNonMatch"),
		"dnsPreset":      str("dnsPreset", "cloudflare"),
		"dns4_1":         str("dns4_1", "1.1.1.1"),
		"dns4_2":         str("dns4_2", "8.8.8.8"),
		"dns6_1":         str("dns6_1", "2606:4700:4700::1111"),
		"dns6_2":         str("dns6_2", "2001:4860:4860::8888"),
		"fakeDns":        on("fakeDns", false),
		"warp":           on("warp", true),
		"warpActive":     warpActive,
		"ads":            on("ads", true),
		"trackers":       on("trackers", false),
		"adult":          on("adult", false),
		"malware":        on("malware", false),
		"hcaptcha":       on("hcaptcha", false),
		"social":         on("social", false),
		"streaming":      on("streaming", false),
		"speedtest":      on("speedtest", false),
		"p2p":            on("p2p", false),
		"private":        on("private", true),
		"active":         active,
		"adsDomains":      sshWsCountLines("/var/lib/ssh-ws/lists/ads.txt", &sshWsRoutingCountsCache.adsMtime, &sshWsRoutingCountsCache.ads),
		"trackersDomains": sshWsCountLines("/var/lib/ssh-ws/lists/trackers.txt", &sshWsRoutingCountsCache.trackersMtime, &sshWsRoutingCountsCache.trackers),
		"adultDomains":    sshWsCountLines("/var/lib/ssh-ws/lists/adult.txt", &sshWsRoutingCountsCache.adultMtime, &sshWsRoutingCountsCache.adult),
		"malwareDomains":  sshWsCountLines("/var/lib/ssh-ws/lists/malware.txt", &sshWsRoutingCountsCache.malwareMtime, &sshWsRoutingCountsCache.malware),
		"allowed":         allowed,
		"blocked":         blocked,
		"warpCount":       warpCount,
		"directCount":     directCount,
		"lastBlocked":     lastBlocked,
		"rules":           rules,
		"visualRules":     visualRules,
	}
}

func sshWsListUsers() ([]sshWsUser, error) {
	g, err := sshWsEnsureGroup()
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	if data, err := os.ReadFile("/etc/group"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) >= 4 && fields[0] == sshWsGroup && fields[3] != "" {
				for _, m := range strings.Split(fields[3], ",") {
					names[m] = true
				}
			}
		}
	}
	if data, err := os.ReadFile("/etc/passwd"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) >= 4 && fields[3] == g.Gid {
				names[fields[0]] = true
			}
		}
	}
	online := sshWsOnlineUids()
	limits := sshWsSpeedLimits()
	connLimits := sshWsConnLimits()
	tlsTypes := sshWsTlsTypes()
	traffic := sshWsTraffic()
	passwords := sshWsPasswords()
	today := time.Now().UTC().Format("2006-01-02")
	users := []sshWsUser{}
	for name := range names {
		u, err := user.Lookup(name)
		if err != nil {
			continue
		}
		hash, shadowDays := sshWsShadow(name)
		expiry := sshWsDisplayExpiry(shadowDays)
		users = append(users, sshWsUser{
			Username: name,
			Expiry:   expiry,
			Blocked:  strings.HasPrefix(hash, "!") || strings.HasPrefix(hash, "*"),
			Online:   online[u.Uid],
			Expired:   expiry != "" && expiry < today,
			SpeedMbps: limits[name],
			MaxConnections: connLimits[name],
			Tls:       tlsTypes[name],
			UpBytes:   traffic[name][0],
			DownBytes: traffic[name][1],
			Password:  passwords[name],
		})
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	return users, nil
}

func sshWsHost(c *gin.Context) string {
	host := c.Request.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		host = "ycrnet.uk"
	}
	return host
}


// Puertos SSH: SOLO manuales, lista PORTS=puerto:activo,... en
// /etc/ssh-ws.conf (ej. PORTS=8080:0,18080:1). Nacen desactivados:
// solo escucha el que el operador active en el panel. Migracion: si
// aun no hay PORTS, se lee el viejo PORT/ENABLE_PORT como unico manual.
func sshWsManualPorts() []sshWsPortState {
	cfg := sshWsConfig()
	ports := []sshWsPortState{}
	seen := map[int]bool{}
	for _, entry := range strings.Split(cfg["PORTS"], ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		num, estado, _ := strings.Cut(entry, ":")
		n, err := strconv.Atoi(strings.TrimSpace(num))
		if err != nil || n < 1 || n > 65535 || seen[n] {
			continue
		}
		seen[n] = true
		ports = append(ports, sshWsPortState{
			Key: strconv.Itoa(n), Label: "Manual", Port: n,
			Enabled: strings.TrimSpace(estado) == "1",
		})
	}
	if len(ports) == 0 {
		n := sshWsCfgPort(cfg, "PORT", 8080)
		ports = append(ports, sshWsPortState{
			Key: strconv.Itoa(n), Label: "Manual", Port: n,
			Enabled: cfg["ENABLE_PORT"] == "1",
		})
	}
	return ports
}

func sshWsCurrentPort() int {
	return sshWsManualPorts()[0].Port
}

func sshWsConfig() map[string]string {
	cfg := map[string]string{}
	data, err := os.ReadFile("/etc/ssh-ws.conf")
	if err != nil {
		return cfg
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			cfg[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return cfg
}

func sshWsCfgPort(cfg map[string]string, key string, def int) int {
	if n, err := strconv.Atoi(cfg[key]); err == nil && n >= 1 && n <= 65535 {
		return n
	}
	return def
}

func sshWsPortStates() []sshWsPortState {
	return sshWsManualPorts()
}

func sshWsReservedPort(c *gin.Context, port int) bool {
	switch port {
	case 22:
		jsonMsg(c, "El 22 es el SSH directo, elige otro", errors.New("reserved port"))
		return true
	case 80:
		jsonMsg(c, "El 80 lo usa acme.sh para renovar el certificado, elige otro", errors.New("reserved port"))
		return true
	case 443, 2096, 8443:
		jsonMsg(c, "Ese puerto lo usa el panel/XHTTP, elige otro", errors.New("reserved port"))
		return true
	}
	return false
}

func sshWsHelper(c *gin.Context) bool {
	if _, err := os.Stat("/usr/local/bin/sshws"); err != nil {
		jsonMsg(c, "No está el comando sshws en el servidor; el servicio ssh-ws solo existe en la laptop del panel", err)
		return false
	}
	return true
}

func sshWsV2Users() []sshWsV2User {
	users := []sshWsV2User{}
	data, err := os.ReadFile("/etc/sshws-v2.json")
	if err != nil {
		return users
	}
	var raw map[string]sshWsV2User
	if json.Unmarshal(data, &raw) != nil {
		return users
	}
	for _, u := range raw {
		users = append(users, u)
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	return users
}

func sshWsInfo(c *gin.Context, username, password, expiry string) gin.H {
	host := sshWsHost(c)
	return gin.H{
		"username":  username,
		"password":  password,
		"expiry":    expiry,
		"host":      host,
		"port":      sshWsCurrentPort(),
		"speedMbps": sshWsSpeedLimits()[username],
		"maxConnections": sshWsConnLimits()[username],
		"tls":       sshWsTlsTypes()[username],
	}
}

func (a *SshWsController) list(c *gin.Context) {
	users, err := sshWsListUsers()
	if err != nil {
		jsonMsg(c, "No se pudieron listar los usuarios SSH WebSocket", err)
		return
	}
	// Los usuarios V2 sincronizados no se muestran en el panel.
	v2Names := map[string]bool{}
	for _, u := range sshWsV2Users() {
		v2Names[u.Username] = true
	}
	visibles := []sshWsUser{}
	var trafficUp, trafficDown int64
	for _, u := range users {
		if !v2Names[u.Username] {
			visibles = append(visibles, u)
			trafficUp += u.UpBytes
			trafficDown += u.DownBytes
		}
	}
	jsonObj(c, gin.H{
		"users":         visibles,
		"host":          sshWsHost(c),
		"port":          sshWsCurrentPort(),
		"portStates":    sshWsPortStates(),
		"banner":        sshWsBanner(),
		"bannerEnabled": sshWsBannerEnabled(),
		"trafficUp":     trafficUp,
		"trafficDown":   trafficDown,
		"routing":       sshWsRoutingState(),
	}, nil)
}

func (a *SshWsController) create(c *gin.Context) {
	req := sshWsBind(c)
	if !sshWsUsernameRe.MatchString(req.Username) {
		jsonMsg(c, "Usuario inválido: minúsculas, números, - o _, 3-32 caracteres", errors.New("invalid username"))
		return
	}
	if req.Days == 0 {
		req.Days = 30
	}
	if req.Days < 1 || req.Days > 3650 {
		jsonMsg(c, "Días inválidos (1-3650)", errors.New("invalid days"))
		return
	}
	if _, err := user.Lookup(req.Username); err == nil {
		jsonMsg(c, "Ese usuario ya existe", errors.New("user exists"))
		return
	}
	speed := 0.0
	if req.SpeedMbps != nil {
		speed = *req.SpeedMbps
	}
	if !sshWsValidSpeed(c, speed) {
		return
	}
	maxConn := 0
	if req.MaxConnections != nil {
		maxConn = *req.MaxConnections
	}
	if !sshWsValidConn(c, maxConn) {
		return
	}
	tls := req.Tls != nil && *req.Tls
	if (speed > 0 || maxConn > 0 || tls) && !sshWsHelper(c) {
		return
	}
	password := req.Password
	if password == "" {
		var err error
		password, err = sshWsGenPassword()
		if err != nil {
			jsonMsg(c, "No se pudo generar la clave", err)
			return
		}
	} else if !sshWsValidPassword(password) {
		jsonMsg(c, "Clave inválida (mínimo 4 caracteres, sin : ni saltos)", errors.New("invalid password"))
		return
	}
	if _, err := sshWsEnsureGroup(); err != nil {
		jsonMsg(c, "No se pudo preparar el grupo sshws", err)
		return
	}
	now := time.Now().UTC()
	expiry := now.AddDate(0, 0, req.Days).Format("2006-01-02")
	shadowExpiry := now.AddDate(0, 0, req.Days+1).Format("2006-01-02")
	if err := sshWsRun("", "useradd", "-M", "-N", "-g", sshWsGroup, "-s", "/bin/false", "-e", shadowExpiry, req.Username); err != nil {
		jsonMsg(c, "No se pudo crear el usuario", err)
		return
	}
	if err := sshWsRun(req.Username+":"+password+"\n", "chpasswd"); err != nil {
		_ = sshWsRun("", "userdel", req.Username)
		jsonMsg(c, "No se pudo poner la clave", err)
		return
	}
	sshWsSavePassword(req.Username, password)
	if speed > 0 {
		if err := sshWsSetSpeed(req.Username, speed); err != nil {
			_ = sshWsRun("", "userdel", req.Username)
			jsonMsg(c, "No se pudo poner el limite de velocidad", err)
			return
		}
	}
	if maxConn > 0 {
		if err := sshWsSetConn(req.Username, maxConn); err != nil {
			_ = sshWsRun("", "userdel", req.Username)
			jsonMsg(c, "No se pudo poner el limite de conexiones", err)
			return
		}
	}
	if _, err := os.Stat("/usr/local/bin/sshws"); err == nil {
		if err := sshWsSetTls(req.Username, tls); err != nil {
			_ = sshWsRun("", "userdel", req.Username)
			jsonMsg(c, "No se pudo poner el tipo TLS", err)
			return
		}
	}
	jsonMsgObj(c, "Usuario SSH WebSocket creado", sshWsInfo(c, req.Username, password, expiry), nil)
}


// edit edita un cliente SSH completo desde el panel: usuario (renombrar),
// clave (vacia = no cambiar), dias restantes (0 = sin vencimiento),
// velocidad y bloqueado. Solo clientes manuales visibles: los V2
// sincronizados se gestionan desde su cliente V2.
func (a *SshWsController) edit(c *gin.Context) {
	req := sshWsBind(c)
	if !sshWsIsMember(req.Username) {
		jsonMsg(c, "No es un usuario SSH WebSocket", errors.New("not sshws user"))
		return
	}
	for _, u := range sshWsV2Users() {
		if u.Username == req.Username {
			jsonMsg(c, "Ese cliente se sincroniza desde V2; editalo en su cliente V2", errors.New("v2 synced user"))
			return
		}
	}
	newName := req.NewUsername
	if newName == "" {
		newName = req.Username
	}
	if !sshWsUsernameRe.MatchString(newName) {
		jsonMsg(c, "Usuario inválido: minúsculas, números, - o _, 3-32 caracteres", errors.New("invalid username"))
		return
	}
	if newName != req.Username {
		if _, err := user.Lookup(newName); err == nil {
			jsonMsg(c, "Ese usuario ya existe", errors.New("user exists"))
			return
		}
	}
	password := req.Password
	if password != "" && !sshWsValidPassword(password) {
		jsonMsg(c, "Clave inválida (mínimo 4 caracteres, sin : ni saltos)", errors.New("invalid password"))
		return
	}
	if req.EditDays != nil && (*req.EditDays < 0 || *req.EditDays > 3650) {
		jsonMsg(c, "Días inválidos (0 = sin vencimiento, máximo 3650)", errors.New("invalid days"))
		return
	}
	if req.SpeedMbps != nil && !sshWsValidSpeed(c, *req.SpeedMbps) {
		return
	}
	if req.MaxConnections != nil && !sshWsValidConn(c, *req.MaxConnections) {
		return
	}
	currentSpeed := sshWsSpeedLimits()[req.Username]
	speedChanged := req.SpeedMbps != nil && *req.SpeedMbps != currentSpeed
	currentConn := sshWsConnLimits()[req.Username]
	connChanged := req.MaxConnections != nil && *req.MaxConnections != currentConn
	currentTls := sshWsTlsTypes()[req.Username]
	tlsChanged := req.Tls != nil && *req.Tls != currentTls
	if (speedChanged || newName != req.Username) && currentSpeed > 0 && !sshWsHelper(c) {
		return
	}
	if (connChanged || newName != req.Username) && currentConn > 0 && !sshWsHelper(c) {
		return
	}
	if (speedChanged || connChanged || tlsChanged) && !sshWsHelper(c) {
		return
	}
	// Renombrar primero; si esta conectado hay que cortar sus sesiones,
	// porque usermod no renombra un usuario en uso.
	if newName != req.Username {
		// Quitar el limite del nombre viejo ANTES de renombrar: el
		// comando sshws solo acepta usuarios que existen.
		if currentSpeed > 0 {
			_ = sshWsSetSpeed(req.Username, 0)
		}
		if currentConn > 0 {
			_ = sshWsRun("", "/usr/local/bin/sshws", "conexiones", req.Username, "borrar")
		}
		_ = sshWsRun("", "/usr/local/bin/sshws", "tipo", req.Username, "borrar")
		_ = sshWsRun("", "/usr/local/bin/sshws", "trafico-mover", req.Username, newName)
		_ = sshWsRun("", "pkill", "-u", req.Username)
		time.Sleep(time.Second)
		if err := sshWsRun("", "usermod", "-l", newName, req.Username); err != nil {
			if currentSpeed > 0 {
				_ = sshWsSetSpeed(req.Username, currentSpeed)
			}
			if currentConn > 0 {
				_ = sshWsSetConn(req.Username, currentConn)
			}
			_ = sshWsSetTls(req.Username, currentTls)
			_ = sshWsRun("", "/usr/local/bin/sshws", "trafico-mover", newName, req.Username)
			jsonMsg(c, "No se pudo renombrar el usuario", err)
			return
		}
		sshWsMovePassword(req.Username, newName)
		if currentSpeed > 0 && !speedChanged {
			_ = sshWsSetSpeed(newName, currentSpeed)
		}
		if currentConn > 0 && !connChanged {
			_ = sshWsSetConn(newName, currentConn)
		}
		if !tlsChanged {
			_ = sshWsSetTls(newName, currentTls)
		}
	}
	if password != "" {
		if err := sshWsRun(newName+":"+password+"\n", "chpasswd"); err != nil {
			jsonMsg(c, "No se pudo cambiar la clave", err)
			return
		}
		sshWsSavePassword(newName, password)
	}
	if req.EditDays != nil {
		shadowExpiry := "-1"
		if *req.EditDays > 0 {
			shadowExpiry = time.Now().UTC().AddDate(0, 0, *req.EditDays+1).Format("2006-01-02")
		}
		if err := sshWsRun("", "chage", "-E", shadowExpiry, newName); err != nil {
			jsonMsg(c, "No se pudo cambiar el vencimiento", err)
			return
		}
	}
	if speedChanged {
		if err := sshWsSetSpeed(newName, *req.SpeedMbps); err != nil {
			jsonMsg(c, "No se pudo poner el limite de velocidad", err)
			return
		}
	}
	if connChanged {
		if err := sshWsSetConn(newName, *req.MaxConnections); err != nil {
			jsonMsg(c, "No se pudo poner el limite de conexiones", err)
			return
		}
	}
	if tlsChanged {
		if err := sshWsSetTls(newName, *req.Tls); err != nil {
			jsonMsg(c, "No se pudo poner el tipo TLS", err)
			return
		}
		// Cortar sesiones abiertas: el tipo nuevo aplica ya.
		_ = sshWsRun("", "pkill", "-u", newName)
	}
	// Bloqueo al final: chpasswd quitaria el ! del hash.
	if req.Blocked != nil {
		hash, _ := sshWsShadow(newName)
		blocked := strings.HasPrefix(hash, "!") || strings.HasPrefix(hash, "*")
		if *req.Blocked && !blocked {
			if err := sshWsRun("", "usermod", "-L", newName); err != nil {
				jsonMsg(c, "No se pudo bloquear", err)
				return
			}
			_ = sshWsRun("", "pkill", "-u", newName)
		} else if !*req.Blocked && blocked {
			if err := sshWsRun("", "usermod", "-U", newName); err != nil {
				jsonMsg(c, "No se pudo desbloquear", err)
				return
			}
		}
	}
	_, shadowDays := sshWsShadow(newName)
	expiry := sshWsDisplayExpiry(shadowDays)
	if password != "" {
		jsonMsgObj(c, "Cliente editado", sshWsInfo(c, newName, password, expiry), nil)
		return
	}
	jsonMsgObj(c, "Cliente editado", gin.H{
		"username": newName, "expiry": expiry,
		"speedMbps": sshWsSpeedLimits()[newName],
		"maxConnections": sshWsConnLimits()[newName],
		"tls":       sshWsTlsTypes()[newName],
	}, nil)
}

func (a *SshWsController) renew(c *gin.Context) {
	req := sshWsBind(c)
	if !sshWsIsMember(req.Username) {
		jsonMsg(c, "No es un usuario SSH WebSocket", errors.New("not sshws user"))
		return
	}
	if req.Days == 0 {
		req.Days = 30
	}
	if req.Days < 1 || req.Days > 3650 {
		jsonMsg(c, "Días inválidos (1-3650)", errors.New("invalid days"))
		return
	}
	_, shadowDays := sshWsShadow(req.Username)
	base := time.Now().UTC()
	if current := sshWsDisplayExpiry(shadowDays); current != "" {
		if t, err := time.Parse("2006-01-02", current); err == nil && t.After(base) {
			base = t
		}
	}
	expiry := base.AddDate(0, 0, req.Days)
	shadowExpiry := expiry.AddDate(0, 0, 1).Format("2006-01-02")
	if err := sshWsRun("", "chage", "-E", shadowExpiry, req.Username); err != nil {
		jsonMsg(c, "No se pudo renovar", err)
		return
	}
	jsonMsgObj(c, "Usuario renovado", gin.H{
		"username": req.Username,
		"expiry":   expiry.Format("2006-01-02"),
	}, nil)
}

func (a *SshWsController) password(c *gin.Context) {
	req := sshWsBind(c)
	if !sshWsIsMember(req.Username) {
		jsonMsg(c, "No es un usuario SSH WebSocket", errors.New("not sshws user"))
		return
	}
	password := req.Password
	if password == "" {
		var err error
		password, err = sshWsGenPassword()
		if err != nil {
			jsonMsg(c, "No se pudo generar la clave", err)
			return
		}
	} else if !sshWsValidPassword(password) {
		jsonMsg(c, "Clave inválida (mínimo 4 caracteres, sin : ni saltos)", errors.New("invalid password"))
		return
	}
	if err := sshWsRun(req.Username+":"+password+"\n", "chpasswd"); err != nil {
		jsonMsg(c, "No se pudo cambiar la clave", err)
		return
	}
	sshWsSavePassword(req.Username, password)
	_, shadowDays := sshWsShadow(req.Username)
	jsonMsgObj(c, "Clave cambiada", sshWsInfo(c, req.Username, password, sshWsDisplayExpiry(shadowDays)), nil)
}

func (a *SshWsController) block(c *gin.Context) {
	req := sshWsBind(c)
	if !sshWsIsMember(req.Username) {
		jsonMsg(c, "No es un usuario SSH WebSocket", errors.New("not sshws user"))
		return
	}
	if err := sshWsRun("", "usermod", "-L", req.Username); err != nil {
		jsonMsg(c, "No se pudo bloquear", err)
		return
	}
	_ = sshWsRun("", "pkill", "-u", req.Username)
	jsonMsg(c, "Usuario bloqueado", nil)
}

func (a *SshWsController) unblock(c *gin.Context) {
	req := sshWsBind(c)
	if !sshWsIsMember(req.Username) {
		jsonMsg(c, "No es un usuario SSH WebSocket", errors.New("not sshws user"))
		return
	}
	if err := sshWsRun("", "usermod", "-U", req.Username); err != nil {
		jsonMsg(c, "No se pudo desbloquear", err)
		return
	}
	jsonMsg(c, "Usuario desbloqueado", nil)
}

func (a *SshWsController) delete(c *gin.Context) {
	req := sshWsBind(c)
	if !sshWsIsMember(req.Username) {
		jsonMsg(c, "No es un usuario SSH WebSocket", errors.New("not sshws user"))
		return
	}
	_ = sshWsSetSpeed(req.Username, 0)
	_ = sshWsRun("", "/usr/local/bin/sshws", "conexiones", req.Username, "borrar")
	_ = sshWsRun("", "/usr/local/bin/sshws", "tipo", req.Username, "borrar")
	_ = sshWsRun("", "/usr/local/bin/sshws", "trafico-borrar", req.Username)
	_ = sshWsRun("", "pkill", "-u", req.Username)
	time.Sleep(time.Second)
	_ = sshWsRun("", "pkill", "-9", "-u", req.Username)
	if err := sshWsRun("", "userdel", req.Username); err != nil {
		jsonMsg(c, "No se pudo eliminar", err)
		return
	}
	sshWsDeletePassword(req.Username)
	jsonMsg(c, "Usuario eliminado", nil)
}

// speed programa el limitador de velocidad (Mbps) de un cliente SSH;
// 0 = sin limite. Lo aplica el proxy ssh-ws en subida y bajada.
func (a *SshWsController) speed(c *gin.Context) {
	req := sshWsBind(c)
	if !sshWsIsMember(req.Username) {
		jsonMsg(c, "No es un usuario SSH WebSocket", errors.New("not sshws user"))
		return
	}
	if req.SpeedMbps == nil {
		jsonMsg(c, "Falta la velocidad", errors.New("missing speed"))
		return
	}
	if !sshWsValidSpeed(c, *req.SpeedMbps) {
		return
	}
	if !sshWsHelper(c) {
		return
	}
	if err := sshWsSetSpeed(req.Username, *req.SpeedMbps); err != nil {
		jsonMsg(c, "No se pudo poner el limite de velocidad", err)
		return
	}
	msg := "Sin limite de velocidad"
	if *req.SpeedMbps > 0 {
		msg = fmt.Sprintf("Velocidad limitada a %s Mbps", strconv.FormatFloat(*req.SpeedMbps, 'f', -1, 64))
	}
	jsonMsgObj(c, msg, gin.H{"username": req.Username, "speedMbps": *req.SpeedMbps}, nil)
}

// port cambia un puerto manual por otro (oldPort -> port; sin oldPort
// cambia el primero). Reutiliza el comando sshws del servidor.
func (a *SshWsController) port(c *gin.Context) {
	req := sshWsBind(c)
	if req.Port < 1 || req.Port > 65535 {
		jsonMsg(c, "Puerto inválido (1-65535)", errors.New("invalid port"))
		return
	}
	if sshWsReservedPort(c, req.Port) {
		return
	}
	old := req.OldPort
	if old == 0 {
		old = sshWsCurrentPort()
	}
	if req.Port == old {
		jsonMsgObj(c, "Ya está en ese puerto", gin.H{"port": req.Port, "portStates": sshWsPortStates()}, nil)
		return
	}
	if !sshWsHelper(c) {
		return
	}
	if err := sshWsRun("", "/usr/local/bin/sshws", "puerto-cambiar", strconv.Itoa(old), strconv.Itoa(req.Port)); err != nil {
		jsonMsg(c, "No se pudo cambiar el puerto", err)
		return
	}
	jsonMsgObj(c, fmt.Sprintf("Puerto cambiado a %d", req.Port), gin.H{
		"port": sshWsCurrentPort(), "portStates": sshWsPortStates(),
	}, nil)
}

// toggle activa/desactiva un puerto manual desde el panel. Por defecto
// todos están desactivados; solo escucha el que el operador active.
func (a *SshWsController) toggle(c *gin.Context) {
	req := sshWsBind(c)
	port := req.Port
	if port == 0 {
		// Compatibilidad: which="main" era el puerto principal.
		if strings.ToLower(strings.TrimSpace(req.Which)) == "main" {
			port = sshWsCurrentPort()
		} else if n, err := strconv.Atoi(strings.TrimSpace(req.Which)); err == nil {
			port = n
		}
	}
	if port < 1 || port > 65535 {
		jsonMsg(c, "Puerto SSH inválido", errors.New("invalid port"))
		return
	}
	if req.Enabled == nil {
		jsonMsg(c, "Falta enabled", errors.New("missing enabled"))
		return
	}
	if !sshWsHelper(c) {
		return
	}
	estado := "off"
	if *req.Enabled {
		estado = "on"
	}
	if err := sshWsRun("", "/usr/local/bin/sshws", "toggle-port", strconv.Itoa(port), estado); err != nil {
		jsonMsg(c, "No se pudo cambiar el puerto", err)
		return
	}
	for _, st := range sshWsPortStates() {
		if st.Port == port && st.Enabled != *req.Enabled {
			jsonMsg(c, "El cambio no quedó aplicado", fmt.Errorf("state mismatch"))
			return
		}
	}
	verbo := "Desactivado"
	if *req.Enabled {
		verbo = "Activado"
	}
	jsonMsgObj(c, verbo, gin.H{
		"port":       sshWsCurrentPort(),
		"portStates": sshWsPortStates(),
	}, nil)
}

// syncV2 sincroniza ya los clientes V2Ray/XHTTP como usuarios SSH:
// mismo nombre (limpio) y clave = clave V2 o UUID del cliente.
func (a *SshWsController) syncV2(c *gin.Context) {
	if _, err := os.Stat("/usr/local/bin/sshws"); err != nil {
		jsonMsg(c, "No está el comando sshws en el servidor; el servicio ssh-ws solo existe en la laptop del panel", err)
		return
	}
	if err := sshWsRun("", "/usr/local/bin/sshws", "sync-v2"); err != nil {
		jsonMsg(c, "No se pudieron sincronizar los usuarios V2", err)
		return
	}
	jsonMsgObj(c, "Sincronizado", gin.H{}, nil)
}

// trafficReset reinicia el contador de trafico de un cliente SSH.
func (a *SshWsController) trafficReset(c *gin.Context) {
	req := sshWsBind(c)
	if !sshWsIsMember(req.Username) {
		jsonMsg(c, "No es un usuario SSH WebSocket", errors.New("not sshws user"))
		return
	}
	if !sshWsHelper(c) {
		return
	}
	if err := sshWsRun("", "/usr/local/bin/sshws", "trafico-reset", req.Username); err != nil {
		jsonMsg(c, "No se pudo reiniciar el contador", err)
		return
	}
	jsonMsgObj(c, "Contador reiniciado", gin.H{"username": req.Username}, nil)
}

// banner guarda el banner SSH que el cliente ve al conectar
// (vacio = sin banner). Lo aplica sshws banner-set en el servidor.
func (a *SshWsController) banner(c *gin.Context) {
	req := sshWsBind(c)
	if req.Banner == nil {
		jsonMsg(c, "Falta el banner", errors.New("missing banner"))
		return
	}
	text := strings.ReplaceAll(*req.Banner, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	if len(text) > 4000 {
		jsonMsg(c, "Banner demasiado largo (maximo 4000 caracteres)", errors.New("banner too long"))
		return
	}
	for _, r := range text {
		if r < 0x20 && r != '\n' && r != '\t' {
			jsonMsg(c, "El banner tiene caracteres no permitidos", errors.New("invalid banner"))
			return
		}
	}
	if !sshWsHelper(c) {
		return
	}
	stdin := text
	if stdin != "" && !strings.HasSuffix(stdin, "\n") {
		stdin += "\n"
	}
	if err := sshWsRun(stdin, "/usr/local/bin/sshws", "banner-set"); err != nil {
		jsonMsg(c, "No se pudo guardar el banner", err)
		return
	}
	msg := "Banner guardado"
	if strings.TrimSpace(text) == "" {
		msg = "Banner quitado"
	}
	jsonMsgObj(c, msg, gin.H{"banner": sshWsBanner(), "bannerEnabled": sshWsBannerEnabled()}, nil)
}

// bannerEnabled enciende/apaga el banner SSH sin borrar su texto:
// apagado no sale nada al conectar, ni el automatico.
func (a *SshWsController) bannerEnabled(c *gin.Context) {
	req := sshWsBind(c)
	if req.Enabled == nil {
		jsonMsg(c, "Falta si el banner va encendido o apagado", errors.New("missing enabled"))
		return
	}
	if !sshWsHelper(c) {
		return
	}
	state := "off"
	msg := "Banner apagado"
	if *req.Enabled {
		state = "on"
		msg = "Banner encendido"
	}
	if err := sshWsRun("", "/usr/local/bin/sshws", "banner-enabled", state); err != nil {
		jsonMsg(c, "No se pudo cambiar el banner", err)
		return
	}
	jsonMsgObj(c, msg, gin.H{"banner": sshWsBanner(), "bannerEnabled": sshWsBannerEnabled()}, nil)
}

// routing guarda el enrutamiento SSH desde el panel: tipo de red, DNS,
// Fake DNS, WARP global y filtros de contenido.
func (a *SshWsController) routing(c *gin.Context) {
	req := sshWsBind(c)
	if req.Routing == nil {
		req.Routing = &sshWsRoutingReq{
			Enabled: req.Enabled, Ads: req.Ads, Trackers: req.Trackers,
			Adult: req.Adult, Malware: req.Malware, Hcaptcha: req.Hcaptcha,
			Social: req.Social, Streaming: req.Streaming, Speedtest: req.Speedtest,
			P2p: req.P2p, Private: req.Private, Warp: req.Warp,
			FakeDns: req.FakeDns, Network: req.Network,
			DomainStrategy: req.DomainStrategy, DnsPreset: req.DnsPreset,
			Dns41: req.Dns41, Dns42: req.Dns42, Dns61: req.Dns61, Dns62: req.Dns62,
		}
	}
	r := req.Routing
	// Validar DNS: deben ser IPs validas de su familia.
	for _, f := range []struct {
		v    *string
		ipv6 bool
		name string
	}{{r.Dns41, false, "IPv4 primario"}, {r.Dns42, false, "IPv4 secundario"},
		{r.Dns61, true, "IPv6 primario"}, {r.Dns62, true, "IPv6 secundario"}} {
		if f.v != nil && *f.v != "" {
			ip := net.ParseIP(strings.TrimSpace(*f.v))
			if ip == nil || (f.ipv6 && !strings.Contains(*f.v, ":")) ||
				(!f.ipv6 && strings.Contains(*f.v, ":")) {
				jsonMsg(c, "DNS invalido: "+f.name, errors.New("invalid dns"))
				return
			}
		}
	}
	if !sshWsHelper(c) {
		return
	}
	prevSpeedtest, _ := sshWsRoutingState()["speedtest"].(bool)
	args := []string{"routing-set"}
	add := func(key string, v *bool) {
		if v != nil {
			val := "0"
			if *v {
				val = "1"
			}
			args = append(args, key+"="+val)
		}
	}
	addStr := func(key string, v *string) {
		if v != nil && strings.TrimSpace(*v) != "" {
			args = append(args, key+"="+strings.TrimSpace(*v))
		}
	}
	add("enabled", r.Enabled)
	add("ads", r.Ads)
	add("trackers", r.Trackers)
	add("adult", r.Adult)
	add("malware", r.Malware)
	add("hcaptcha", r.Hcaptcha)
	add("social", r.Social)
	add("streaming", r.Streaming)
	add("speedtest", r.Speedtest)
	add("p2p", r.P2p)
	add("private", r.Private)
	add("warp", r.Warp)
	add("fakeDns", r.FakeDns)
	addStr("network", r.Network)
	addStr("domainStrategy", r.DomainStrategy)
	addStr("dnsPreset", r.DnsPreset)
	addStr("dns4_1", r.Dns41)
	addStr("dns4_2", r.Dns42)
	addStr("dns6_1", r.Dns61)
	addStr("dns6_2", r.Dns62)
	if len(args) == 1 {
		jsonMsg(c, "Sin cambios", errors.New("no routing fields"))
		return
	}
	if err := sshWsRun("", "/usr/local/bin/sshws", args...); err != nil {
		jsonMsg(c, "No se pudo guardar el enrutamiento", err)
		return
	}
	// El bloqueo de pruebas de velocidad tambien cubre los clientes
	// VLESS/Xray, no solo SSH: se sincroniza la regla del nucleo.
	if r.Speedtest != nil && *r.Speedtest != prevSpeedtest {
		if err := a.applySpeedtestBlock(*r.Speedtest); err != nil {
			old := "0"
			if prevSpeedtest {
				old = "1"
			}
			_ = sshWsRun("", "/usr/local/bin/sshws", "routing-set", "speedtest="+old)
			jsonMsg(c, "No se pudo aplicar el bloqueo de velocidad en Xray", err)
			return
		}
	}
	jsonMsgObj(c, "Enrutamiento guardado", gin.H{"routing": sshWsRoutingState()}, nil)
}

// Dominios de medicion de velocidad (paginas y apps/APK): Ookla
// Speedtest, Fast.com, nPerf, Cloudflare, M-Lab/Google, Opensignal,
// Speedcheck y similares. La palabra clave atrapa los servidores de
// prueba de los proveedores (speedtest.<proveedor>...).
var sshWsSpeedtestDomains = []string{
	"keyword:speedtest",
	"keyword:speed-test",
	"keyword:testdevelocidad",
	"keyword:pruebadevelocidad",
	"domain:speedtest.net",
	"domain:speedtestcustom.com",
	"domain:ookla.com",
	"domain:ooklaserver.net",
	"domain:fast.com",
	"domain:nperf.com",
	"domain:testdebit.info",
	"domain:speedcheck.org",
	"domain:speedcheck.io",
	"domain:speedsmart.net",
	"domain:opensignal.com",
	"domain:measurementlab.net",
	"domain:measurement-lab.org",
	"full:speed.cloudflare.com",
	"domain:speedof.me",
	"domain:meter.net",
	"domain:bandwidthplace.com",
	"domain:testmy.net",
	"domain:pingtest.net",
	"domain:speed.io",
	"domain:librespeed.org",
}

const sshWsSpeedtestRuleTag = "net-servic-speedtest"

// applySpeedtestBlock pone o quita en la plantilla de Xray la regla que
// manda las pruebas de velocidad al outbound bloqueado, y recarga el
// nucleo si esta corriendo. La regla se reconoce por su ruleTag, asi
// no toca ninguna otra regla del operador.
func (a *SshWsController) applySpeedtestBlock(enabled bool) error {
	template, err := a.settingService.GetXrayConfigTemplate()
	if err != nil {
		return err
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(template), &cfg); err != nil {
		return err
	}
	// Asegurar el outbound bloqueado.
	outbounds, _ := cfg["outbounds"].([]any)
	hasBlocked := false
	for _, raw := range outbounds {
		if ob, ok := raw.(map[string]any); ok && ob["tag"] == "blocked" {
			hasBlocked = true
		}
	}
	if !hasBlocked {
		outbounds = append(outbounds, map[string]any{
			"tag": "blocked", "protocol": "blackhole",
		})
		cfg["outbounds"] = outbounds
	}
	routing, _ := cfg["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
	}
	rulesRaw, _ := routing["rules"].([]any)
	rules := make([]any, 0, len(rulesRaw)+1)
	for _, raw := range rulesRaw {
		if rule, ok := raw.(map[string]any); ok &&
			rule["ruleTag"] == sshWsSpeedtestRuleTag {
			continue
		}
		rules = append(rules, raw)
	}
	if enabled {
		domains := make([]any, 0, len(sshWsSpeedtestDomains))
		for _, d := range sshWsSpeedtestDomains {
			domains = append(domains, d)
		}
		rule := map[string]any{
			"type":         "field",
			"ruleTag":      sshWsSpeedtestRuleTag,
			"domain":       domains,
			"outboundTag":  "blocked",
		}
		rules = append([]any{rule}, rules...)
	}
	routing["rules"] = rules
	cfg["routing"] = routing
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := a.xraySettingService.SaveXraySetting(string(data)); err != nil {
		return err
	}
	if a.xrayService.IsXrayRunning() {
		if err := a.xrayService.RestartXray(false); err != nil &&
			!errors.Is(err, service.ErrGeofileDownloading) {
			return err
		}
	}
	return nil
}

// warpRefresh reinicia la ruta WARP y devuelve el trace de Cloudflare.
func (a *SshWsController) warpRefresh(c *gin.Context) {
	if !sshWsHelper(c) {
		return
	}
	if err := sshWsRun("", "/usr/local/bin/sshws", "warp-refresh"); err != nil {
		jsonMsg(c, "No se pudo actualizar la ruta WARP", err)
		return
	}
	jsonMsgObj(c, "Ruta WARP actualizada", gin.H{"routing": sshWsRoutingState()}, nil)
}

// routingRulesJSON guarda las reglas visuales: destino -> salida
// (direct / warp / block), en orden de prioridad.
func (a *SshWsController) routingRulesJSON(c *gin.Context) {
	req := sshWsBind(c)
	if req.RulesJSON == nil {
		jsonMsg(c, "Faltan las reglas", errors.New("missing rules"))
		return
	}
	var parsed []struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Destination string `json:"destination"`
		Output      string `json:"output"`
		Enabled     bool   `json:"enabled"`
	}
	if err := json.Unmarshal([]byte(*req.RulesJSON), &parsed); err != nil {
		jsonMsg(c, "Reglas invalidas", err)
		return
	}
	if len(parsed) > 200 {
		jsonMsg(c, "Demasiadas reglas (maximo 200)", errors.New("too many rules"))
		return
	}
	for _, r := range parsed {
		dest := strings.TrimSpace(strings.ToLower(r.Destination))
		if dest == "" || len(dest) > 253 {
			jsonMsg(c, "Destino invalido: "+r.Destination, errors.New("invalid destination"))
			return
		}
		if r.Output != "direct" && r.Output != "warp" && r.Output != "block" {
			jsonMsg(c, "Salida invalida: "+r.Output, errors.New("invalid output"))
			return
		}
		if strings.HasPrefix(dest, "port:") {
			n, err := strconv.Atoi(dest[5:])
			if err != nil || n < 1 || n > 65535 {
				jsonMsg(c, "Puerto invalido: "+r.Destination, errors.New("invalid port"))
				return
			}
			continue
		}
		if !sshWsRuleRe.MatchString(dest) {
			jsonMsg(c, "Destino invalido: "+r.Destination+" (dominio, IP/CIDR o port:443)", errors.New("invalid destination"))
			return
		}
	}
	clean, _ := json.Marshal(parsed)
	if !sshWsHelper(c) {
		return
	}
	if err := sshWsRun(string(clean)+"\n", "/usr/local/bin/sshws", "routing-rules-json-set"); err != nil {
		jsonMsg(c, "No se pudieron guardar las reglas", err)
		return
	}
	jsonMsgObj(c, "Reglas guardadas", gin.H{"routing": sshWsRoutingState()}, nil)
}

var sshWsRuleRe = regexp.MustCompile(`^!?([a-z0-9_-]+(\.[a-z0-9_-]+)+|\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?|[0-9a-f:]+(/\d{1,3})?)$`)

// routingRules guarda las reglas personalizadas: una por linea, dominio
// o IP/CIDR para bloquear, !dominio para permitir (permitir gana).
func (a *SshWsController) routingRules(c *gin.Context) {
	req := sshWsBind(c)
	if req.Rules == nil {
		jsonMsg(c, "Faltan las reglas", errors.New("missing rules"))
		return
	}
	text := strings.ReplaceAll(*req.Rules, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	if len(text) > 20000 {
		jsonMsg(c, "Reglas demasiado largas (maximo 20000 caracteres)", errors.New("rules too long"))
		return
	}
	lines := strings.Split(text, "\n")
	if len(lines) > 1000 {
		jsonMsg(c, "Demasiadas reglas (maximo 1000 lineas)", errors.New("too many rules"))
		return
	}
	for _, line := range lines {
		t := strings.TrimSpace(strings.ToLower(line))
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if !sshWsRuleRe.MatchString(t) {
			jsonMsg(c, "Regla invalida: "+line+" (dominio o IP/CIDR, !dominio para permitir)", errors.New("invalid rule"))
			return
		}
	}
	if !sshWsHelper(c) {
		return
	}
	stdin := text
	if stdin != "" && !strings.HasSuffix(stdin, "\n") {
		stdin += "\n"
	}
	if err := sshWsRun(stdin, "/usr/local/bin/sshws", "routing-rules-set"); err != nil {
		jsonMsg(c, "No se pudieron guardar las reglas", err)
		return
	}
	jsonMsgObj(c, "Reglas guardadas", gin.H{"routing": sshWsRoutingState()}, nil)
}
