package controller

// NET-SERVIC: gestión de usuarios VPN SSH WebSocket desde el panel.
// Los usuarios son cuentas del sistema en el grupo "sshws", sin shell
// (/bin/false), pensadas solo para túnel SSH. Los puertos WebSocket los
// sirve el servicio ssh-ws del servidor: puerto principal manual
// (directo al 22, encabezado 101, sin payload; 8080 por defecto),
// 8880 sin payload y 2087 TLS/WSS. El puerto manual se cambia desde
// el panel reutilizando el comando sshws del servidor, que valida,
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

	"github.com/mhsanaei/3x-ui/v3/internal/web/session"

	"github.com/gin-gonic/gin"
)

const sshWsGroup = "sshws"

var sshWsUsernameRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{2,31}$`)

type SshWsController struct {
	BaseController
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
	g.POST("/renew", a.renew)
	g.POST("/password", a.password)
	g.POST("/block", a.block)
	g.POST("/unblock", a.unblock)
	g.POST("/delete", a.delete)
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
	Username string `json:"username"`
	Expiry   string `json:"expiry"`
	Blocked  bool   `json:"blocked"`
	Online   bool   `json:"online"`
	Expired  bool   `json:"expired"`
}

type sshWsRequest struct {
	Username string `json:"username" form:"username"`
	Days     int    `json:"days" form:"days"`
	Password string `json:"password" form:"password"`
	Port     int    `json:"port" form:"port"`
	Which    string `json:"which" form:"which"`
	Enabled  *bool  `json:"enabled" form:"enabled"`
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
			Expired:  expiry != "" && expiry < today,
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


// sshWsCurrentPort lee el puerto principal manual de /etc/ssh-ws.conf
// (PORT=...); si no existe o es inválido, el defecto es 8080.
func sshWsCurrentPort() int {
	data, err := os.ReadFile("/etc/ssh-ws.conf")
	if err == nil {
		port := 0
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "PORT=") {
				if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "PORT="))); err == nil {
					port = n
				}
			}
		}
		if port >= 1 && port <= 65535 {
			return port
		}
	}
	return 8080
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

// Los puertos SSH nacen DESACTIVADOS: solo escucha el que el operador
// active con su interruptor en el panel (ENABLE_*=1 en /etc/ssh-ws.conf).
func sshWsPortStates() []sshWsPortState {
	cfg := sshWsConfig()
	return []sshWsPortState{
		{Key: "main", Label: "Manual (directo al 22, encabezado 101, sin payload)", Port: sshWsCfgPort(cfg, "PORT", 8080), Enabled: cfg["ENABLE_PORT"] == "1"},
		{Key: "alt", Label: "Sin payload", Port: sshWsCfgPort(cfg, "PORT_ALT", 8880), Enabled: cfg["ENABLE_ALT"] == "1"},
		{Key: "tls", Label: "TLS (WSS)", Port: sshWsCfgPort(cfg, "PORT_TLS", 2087), Enabled: cfg["ENABLE_TLS"] == "1"},
	}
}

func sshWsPortsText() string {
	parts := []string{}
	for _, st := range sshWsPortStates() {
		estado := "desactivado"
		if st.Enabled {
			estado = "activado"
		}
		parts = append(parts, fmt.Sprintf("%d %s (%s)", st.Port, st.Label, estado))
	}
	return strings.Join(parts, " | ")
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
		"username": username,
		"password": password,
		"expiry":   expiry,
		"host":     host,
		"port":     sshWsCurrentPort(),
		"ports":    sshWsPortsText(),
		"payload":  "",
	}
}

func (a *SshWsController) list(c *gin.Context) {
	users, err := sshWsListUsers()
	if err != nil {
		jsonMsg(c, "No se pudieron listar los usuarios SSH WebSocket", err)
		return
	}
	jsonObj(c, gin.H{
		"users":   users,
		"host":    sshWsHost(c),
		"port":    sshWsCurrentPort(),
		"ports":      sshWsPortsText(),
		"portStates": sshWsPortStates(),
		"v2Users":    sshWsV2Users(),
		"payload":    "",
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
	jsonMsgObj(c, "Usuario SSH WebSocket creado", sshWsInfo(c, req.Username, password, expiry), nil)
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
	_ = sshWsRun("", "pkill", "-u", req.Username)
	time.Sleep(time.Second)
	_ = sshWsRun("", "pkill", "-9", "-u", req.Username)
	if err := sshWsRun("", "userdel", req.Username); err != nil {
		jsonMsg(c, "No se pudo eliminar", err)
		return
	}
	jsonMsg(c, "Usuario eliminado", nil)
}

// port cambia el puerto principal manual SSH Python desde el panel.
// Reutiliza `sshws puerto <n>` del servidor: valida puertos reservados
// y en uso, guarda /etc/ssh-ws.conf, reinicia ssh-ws, verifica el
// encabezado 101 + banner SSH y revierte solo si falla.
func (a *SshWsController) port(c *gin.Context) {
	req := sshWsBind(c)
	if req.Port < 1 || req.Port > 65535 {
		jsonMsg(c, "Puerto inválido (1-65535)", errors.New("invalid port"))
		return
	}
	switch req.Port {
	case 22:
		jsonMsg(c, "El 22 es el SSH directo, elige otro", errors.New("reserved port"))
		return
	case 80:
		jsonMsg(c, "El 80 lo usa acme.sh para renovar el certificado, elige otro", errors.New("reserved port"))
		return
	case 443, 2096, 8443:
		jsonMsg(c, "Ese puerto lo usa el panel/XHTTP, elige otro", errors.New("reserved port"))
		return
	case 2087, 8880:
		jsonMsg(c, "Ese puerto ya es extra SSH-WS, elige otro", errors.New("reserved port"))
		return
	}
	if req.Port == sshWsCurrentPort() {
		jsonMsgObj(c, "Ya está en ese puerto", gin.H{
			"port":    req.Port,
			"ports":   sshWsPortsText(),
			"payload": "",
		}, nil)
		return
	}
	if _, err := os.Stat("/usr/local/bin/sshws"); err != nil {
		jsonMsg(c, "No está el comando sshws en el servidor; el servicio ssh-ws solo existe en la laptop del panel", err)
		return
	}
	if err := sshWsRun("", "/usr/local/bin/sshws", "puerto", strconv.Itoa(req.Port)); err != nil {
		jsonMsg(c, "No se pudo cambiar el puerto", err)
		return
	}
	if got := sshWsCurrentPort(); got != req.Port {
		jsonMsg(c, "El puerto no quedó aplicado", fmt.Errorf("port is %d", got))
		return
	}
	jsonMsgObj(c, fmt.Sprintf("Puerto cambiado a %d (directo al 22, encabezado 101, sin payload)", req.Port), gin.H{
		"port":    req.Port,
		"ports":      sshWsPortsText(),
		"portStates": sshWsPortStates(),
		"v2Users":    sshWsV2Users(),
		"payload":    "",
	}, nil)
}


// toggle activa/desactiva un puerto SSH desde el panel. Por defecto
// todos están desactivados; solo escucha el que el operador active.
func (a *SshWsController) toggle(c *gin.Context) {
	req := sshWsBind(c)
	which := strings.ToLower(strings.TrimSpace(req.Which))
	if which != "main" && which != "alt" && which != "tls" {
		jsonMsg(c, "Puerto SSH inválido", errors.New("invalid which"))
		return
	}
	if req.Enabled == nil {
		jsonMsg(c, "Falta enabled", errors.New("missing enabled"))
		return
	}
	if _, err := os.Stat("/usr/local/bin/sshws"); err != nil {
		jsonMsg(c, "No está el comando sshws en el servidor; el servicio ssh-ws solo existe en la laptop del panel", err)
		return
	}
	estado := "off"
	if *req.Enabled {
		estado = "on"
	}
	if err := sshWsRun("", "/usr/local/bin/sshws", "toggle", which, estado); err != nil {
		jsonMsg(c, "No se pudo cambiar el puerto", err)
		return
	}
	for _, st := range sshWsPortStates() {
		if st.Key == which && st.Enabled != *req.Enabled {
			jsonMsg(c, "El cambio no quedó aplicado", fmt.Errorf("state mismatch"))
			return
		}
	}
	verbo := "desactivado"
	if *req.Enabled {
		verbo = "activado"
	}
	jsonMsgObj(c, fmt.Sprintf("Puerto SSH %s %s", which, verbo), gin.H{
		"port":       sshWsCurrentPort(),
		"ports":      sshWsPortsText(),
		"portStates": sshWsPortStates(),
		"payload":    "",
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
	jsonMsgObj(c, "Usuarios V2 sincronizados con SSH", gin.H{
		"v2Users": sshWsV2Users(),
	}, nil)
}
