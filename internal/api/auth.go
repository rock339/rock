package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rockproxy/rock/internal/auth"
	"github.com/rockproxy/rock/internal/store"
)

const (
	sessionCookie = "rock_session"
	csrfCookie    = "rock_csrf"
)

// Scope ranks API permissions.
type Scope int

const (
	scopeRead Scope = iota + 1
	scopeWrite
	scopeAdmin
)

func (s Scope) String() string {
	switch s {
	case scopeRead:
		return "read"
	case scopeWrite:
		return "write"
	case scopeAdmin:
		return "admin"
	}
	return "unknown"
}

func parseScope(v string) (Scope, bool) {
	switch v {
	case "read":
		return scopeRead, true
	case "write":
		return scopeWrite, true
	case "admin":
		return scopeAdmin, true
	}
	return 0, false
}

// Principal is the authenticated caller.
type Principal struct {
	Name      string
	UserID    int64
	SessionID string
	TokenID   string
	Scope     Scope
	ViaCookie bool
	CSRF      string
	Via       string
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (*Principal, bool) {
	token := bearerToken(r)
	if token == "" && queryTokenAllowed(r) {
		token = r.URL.Query().Get("token")
	}
	if token != "" && s.opts.Secret != "" &&
		subtle.ConstantTimeCompare([]byte(token), []byte(s.opts.Secret)) == 1 {
		return &Principal{Name: "token", Scope: scopeAdmin, Via: "secret"}, true
	}
	if s.opts.Store != nil {
		if p, ok := s.authenticateStore(w, r, token); ok {
			return p, true
		}
		return nil, false
	}
	if token == "" {
		if s.opts.Secret == "" && s.opts.AllowAnonymousLoopback && isLoopback(r.RemoteAddr) {
			return &Principal{Name: "anonymous", Scope: scopeAdmin, Via: "anonymous"}, true
		}
		writeError(w, http.StatusUnauthorized, "authentication_required",
			"a bearer token is required", nil)
		return nil, false
	}
	writeError(w, http.StatusUnauthorized, "authentication_required",
		"a valid bearer token is required", nil)
	return nil, false
}

func (s *Server) authenticateStore(w http.ResponseWriter, r *http.Request, token string) (*Principal, bool) {
	now := time.Now().Unix()
	if token != "" {
		hash := auth.HashToken(token)
		sess, err := s.opts.Store.SessionByHash(r.Context(), hash)
		if err == nil {
			if sess.Revoked || sess.ExpiresAt <= now {
				writeError(w, http.StatusUnauthorized, "authentication_required", "session expired", nil)
				return nil, false
			}
			if now-sess.LastSeen > 60 {
				_, _, ttl := s.authPolicy(r.Context())
				_ = s.opts.Store.TouchSession(r.Context(), sess.ID, now, now+int64(ttl/time.Second))
			}
			return &Principal{
				Name: sess.Username, UserID: sess.UserID, SessionID: sess.ID,
				Scope: scopeAdmin, CSRF: sess.CSRF, Via: "session",
			}, true
		}
		tok, userID, err := s.opts.Store.TokenByHash(r.Context(), hash)
		if err == nil {
			scope, ok := parseScope(tok.Scope)
			if !ok {
				scope = scopeRead
			}
			if now-tok.LastUsedAt > 60 {
				_ = s.opts.Store.TouchToken(r.Context(), tok.ID)
			}
			return &Principal{Name: tok.Name, UserID: userID, TokenID: tok.ID, Scope: scope, Via: "token"}, true
		}
	}
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		sess, err := s.opts.Store.SessionByHash(r.Context(), auth.HashToken(c.Value))
		if err == nil && !sess.Revoked && sess.ExpiresAt > now {
			if now-sess.LastSeen > 60 {
				_, _, ttl := s.authPolicy(r.Context())
				expires := now + int64(ttl/time.Second)
				_ = s.opts.Store.TouchSession(r.Context(), sess.ID, now, expires)
				setSessionCookies(w, r, auth.SessionSecret{Token: c.Value, CSRF: sess.CSRF}, time.Unix(expires, 0))
			}
			return &Principal{
				Name: sess.Username, UserID: sess.UserID, SessionID: sess.ID,
				Scope: scopeAdmin, CSRF: sess.CSRF, ViaCookie: true, Via: "cookie",
			}, true
		}
	}
	if n, err := s.opts.Store.UserCount(r.Context()); err == nil && n == 0 {
		writeError(w, http.StatusUnauthorized, "authentication_required",
			"administrator setup is required", map[string]any{"setup_required": true})
		return nil, false
	}
	writeError(w, http.StatusUnauthorized, "authentication_required",
		"a valid session or bearer token is required", nil)
	return nil, false
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
}

// queryTokenAllowed keeps tokens out of URLs except for SSE clients, which
// cannot set an Authorization header from EventSource.
func queryTokenAllowed(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	switch r.URL.Path {
	case "/api/v1/events", "/api/v1/logs", "/api/v1/dns/log":
		return true
	}
	return false
}

func requireScope(w http.ResponseWriter, r *http.Request, min Scope) bool {
	p := principalFrom(r)
	if p == nil {
		writeError(w, http.StatusUnauthorized, "authentication_required", "authentication required", nil)
		return false
	}
	if p.Scope < min {
		writeError(w, http.StatusForbidden, "permission_denied",
			"this token scope cannot perform the request",
			map[string]any{"scope": p.Scope.String(), "required": min.String()})
		return false
	}
	return true
}

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}$`)

func (s *Server) authPolicy(ctx context.Context) (max int, lock time.Duration, ttl time.Duration) {
	max, lock, ttl = 5, 5*time.Minute, 12*time.Hour
	if s.opts.Store == nil {
		return
	}
	if v, ok, _ := s.opts.Store.Setting(ctx, keyLoginMaxFailures); ok {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 100 {
			max = n
		}
	}
	if v, ok, _ := s.opts.Store.Setting(ctx, keyLockoutSeconds); ok {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 86400 {
			lock = time.Duration(n) * time.Second
		}
	}
	if v, ok, _ := s.opts.Store.Setting(ctx, keySessionTTLHours); ok {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 24*30 {
			ttl = time.Duration(n) * time.Hour
		}
	}
	return
}

func (s *Server) audit(r *http.Request, actor, action, target, detail string) {
	if s.opts.Store == nil {
		return
	}
	_ = s.opts.Store.AppendAudit(r.Context(), actor, action, target, detail, clientIP(r))
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.opts.Store == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "accounts are disabled in this process", nil)
		return
	}
	n, err := s.opts.Store.UserCount(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	if n > 0 {
		writeError(w, http.StatusConflict, "state_conflict", "an administrator already exists", nil)
		return
	}
	if !authorizePeer(w, r) {
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	name := store.NormalizeUsername(body.Username)
	if !usernamePattern.MatchString(name) {
		writeError(w, http.StatusBadRequest, "invalid_argument",
			"username must be 3-32 characters of letters, digits, dot, dash or underscore", nil)
		return
	}
	if err := auth.ValidatePassword(body.Password); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error(), nil)
		return
	}
	hash, err := auth.HashPassword(body.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	code, err := auth.NewRecoveryCode()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	recoveryHash, err := auth.HashPassword(auth.NormalizeRecoveryCode(code))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	user, err := s.opts.Store.CreateFirstUser(r.Context(), name, hash, recoveryHash)
	if err != nil {
		if errors.Is(err, store.ErrAlreadyInitialized) {
			writeError(w, http.StatusConflict, "state_conflict", "an administrator already exists", nil)
			return
		}
		writeError(w, http.StatusConflict, "state_conflict", "cannot create the administrator", nil)
		return
	}
	s.audit(r, name, "auth.setup", "user/"+name, "administrator created")
	s.events.Publish("auth.setup", map[string]any{"username": name})
	payload, ok := s.startSession(w, r, user)
	if !ok {
		return
	}
	payload["recovery_code"] = code
	payload["message"] = "store this recovery code; it is shown only once"
	writeJSON(w, http.StatusCreated, payload)
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.opts.Store == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "accounts are disabled in this process", nil)
		return
	}
	n, err := s.opts.Store.UserCount(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	if n == 0 {
		writeError(w, http.StatusConflict, "state_conflict", "administrator setup is required",
			map[string]any{"setup_required": true})
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	name := store.NormalizeUsername(body.Username)
	ip := clientIP(r)
	max, lock, _ := s.authPolicy(r.Context())
	fail, err := s.opts.Store.Failures(r.Context(), name, ip)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	now := time.Now().Unix()
	if fail.LockedUntil > now {
		wait := fail.LockedUntil - now
		w.Header().Set("Retry-After", strconv.FormatInt(wait, 10))
		s.audit(r, name, "auth.login_locked", "user/"+name, "locked for "+strconv.FormatInt(wait, 10)+"s")
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many failed logins; try again later",
			map[string]any{"retry_after_seconds": wait})
		return
	}
	user, err := s.opts.Store.UserByName(r.Context(), name)
	ok := err == nil && auth.VerifyPassword(user.PasswordHash, body.Password)
	if !ok {
		st, _ := s.opts.Store.RecordFailure(r.Context(), name, ip, max, lock)
		s.audit(r, name, "auth.login_failed", "user/"+name, "invalid credentials")
		details := map[string]any{"remaining": max - st.Count}
		if st.LockedUntil > now {
			details["locked_until"] = unixToRFC3339(st.LockedUntil)
		}
		writeError(w, http.StatusUnauthorized, "authentication_required",
			"invalid username or password", details)
		return
	}
	_ = s.opts.Store.ClearFailures(r.Context(), name, ip)
	s.audit(r, name, "auth.login", "user/"+name, "password login from "+ip)
	s.events.Publish("auth.login", map[string]any{"username": name, "ip": ip})
	payload, ok := s.startSession(w, r, user)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

// startSession creates a session, sets cookies and returns the response body.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, user *store.User) (map[string]any, bool) {
	secret, err := auth.NewSessionSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return nil, false
	}
	_, _, ttl := s.authPolicy(r.Context())
	now := time.Now()
	expires := now.Add(ttl)
	if err := s.opts.Store.CreateSession(r.Context(), secret.ID, user.ID, auth.HashToken(secret.Token),
		secret.CSRF, clientIP(r), r.UserAgent(), now.Unix(), expires.Unix()); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return nil, false
	}
	setSessionCookies(w, r, secret, expires)
	return map[string]any{
		"user":           userView(user),
		"token":          secret.Token,
		"csrf":           secret.CSRF,
		"expires_at":     expires.Unix(),
		"expires_at_iso": expires.UTC().Format(time.RFC3339),
	}, true
}

func userView(u *store.User) map[string]any {
	return map[string]any{
		"id":          u.ID,
		"username":    u.Username,
		"role":        u.Role,
		"must_change": u.MustChange,
		"created_at":  u.CreatedAt,
	}
}

func setSessionCookies(w http.ResponseWriter, r *http.Request, secret auth.SessionSecret, expires time.Time) {
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	maxAge := int(time.Until(expires).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: secret.Token, Path: "/", HttpOnly: true,
		Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: maxAge,
	})
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookie, Value: secret.CSRF, Path: "/", HttpOnly: false,
		Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: maxAge,
	})
}

func clearSessionCookies(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, MaxAge: -1, SameSite: http.SameSiteStrictMode})
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: "", Path: "/", MaxAge: -1, SameSite: http.SameSiteStrictMode})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	p := principalFrom(r)
	out := map[string]any{
		"name":     p.Name,
		"scope":    p.Scope.String(),
		"via":      p.Via,
		"user":     nil,
		"csrf":     p.CSRF,
		"sessions": s.opts.Store != nil,
	}
	if s.opts.Store != nil && p.UserID != 0 {
		out["session_id"] = p.SessionID
		if u, err := s.opts.Store.UserByID(r.Context(), p.UserID); err == nil {
			out["user"] = userView(u)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	p := principalFrom(r)
	if s.opts.Store != nil && p.SessionID != "" {
		_ = s.opts.Store.RevokeSession(r.Context(), p.SessionID)
		s.audit(r, p.Name, "auth.logout", "session/"+p.SessionID, "session revoked")
		s.events.Publish("auth.logout", map[string]any{"username": p.Name, "session": p.SessionID})
	}
	clearSessionCookies(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAuthPassword(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.opts.Store == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "accounts are disabled in this process", nil)
		return
	}
	p := principalFrom(r)
	if p.UserID == 0 {
		writeError(w, http.StatusForbidden, "permission_denied", "password change requires an account session", nil)
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	user, err := s.opts.Store.UserByID(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	if !auth.VerifyPassword(user.PasswordHash, body.CurrentPassword) {
		s.audit(r, p.Name, "auth.password_failed", "user/"+p.Name, "wrong current password")
		writeError(w, http.StatusUnauthorized, "authentication_required", "current password is wrong", nil)
		return
	}
	if err := auth.ValidatePassword(body.NewPassword); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error(), nil)
		return
	}
	if body.NewPassword == body.CurrentPassword {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "new password must differ from the current one", nil)
		return
	}
	hash, err := auth.HashPassword(body.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	if err := s.opts.Store.UpdatePassword(r.Context(), p.UserID, hash); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	if err := s.opts.Store.RevokeUserSessions(r.Context(), p.UserID, p.SessionID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	s.audit(r, p.Name, "auth.password_change", "user/"+p.Name, "other sessions revoked")
	s.events.Publish("auth.password_change", map[string]any{"username": p.Name})
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "revoked_other_sessions": true})
}

func (s *Server) handleAuthRecoveryCode(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.opts.Store == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "accounts are disabled in this process", nil)
		return
	}
	p := principalFrom(r)
	if p.UserID == 0 {
		writeError(w, http.StatusForbidden, "permission_denied", "recovery codes require an account session", nil)
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	user, err := s.opts.Store.UserByID(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	if !auth.VerifyPassword(user.PasswordHash, body.Password) {
		writeError(w, http.StatusUnauthorized, "authentication_required", "password is wrong", nil)
		return
	}
	code, err := auth.NewRecoveryCode()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	hash, err := auth.HashPassword(auth.NormalizeRecoveryCode(code))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	if err := s.opts.Store.UpdateRecovery(r.Context(), p.UserID, hash); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	s.audit(r, p.Name, "auth.recovery_rotate", "user/"+p.Name, "recovery code rotated")
	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_code": code,
		"message":       "store this code; it is shown only once",
	})
}

func (s *Server) handleAuthRecover(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.opts.Store == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "accounts are disabled in this process", nil)
		return
	}
	if !authorizePeer(w, r) {
		return
	}
	var body struct {
		Username     string `json:"username"`
		RecoveryCode string `json:"recovery_code"`
		NewPassword  string `json:"new_password"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	name := store.NormalizeUsername(body.Username)
	ip := clientIP(r)
	max, lock, _ := s.authPolicy(r.Context())
	fail, _ := s.opts.Store.Failures(r.Context(), "recover:"+name, ip)
	if fail.LockedUntil > time.Now().Unix() {
		wait := fail.LockedUntil - time.Now().Unix()
		w.Header().Set("Retry-After", strconv.FormatInt(wait, 10))
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many failed recovery attempts; try again later",
			map[string]any{"retry_after_seconds": wait})
		return
	}
	user, err := s.opts.Store.UserByName(r.Context(), name)
	if err != nil || user.RecoveryHash == "" ||
		!auth.VerifyPassword(user.RecoveryHash, auth.NormalizeRecoveryCode(body.RecoveryCode)) {
		_, _ = s.opts.Store.RecordFailure(r.Context(), "recover:"+name, ip, max, lock)
		s.audit(r, name, "auth.recover_failed", "user/"+name, "invalid recovery code")
		writeError(w, http.StatusUnauthorized, "authentication_required", "invalid username or recovery code", nil)
		return
	}
	if err := auth.ValidatePassword(body.NewPassword); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error(), nil)
		return
	}
	hash, err := auth.HashPassword(body.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	code, err := auth.NewRecoveryCode()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	recoveryHash, err := auth.HashPassword(auth.NormalizeRecoveryCode(code))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	if err := s.opts.Store.UpdatePassword(r.Context(), user.ID, hash); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	if err := s.opts.Store.UpdateRecovery(r.Context(), user.ID, recoveryHash); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	_ = s.opts.Store.ClearFailures(r.Context(), "recover:"+name, ip)
	_ = s.opts.Store.RevokeUserSessions(r.Context(), user.ID, "")
	s.audit(r, name, "auth.recover", "user/"+name, "password reset with recovery code")
	s.events.Publish("auth.recover", map[string]any{"username": name})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"recovery_code": code,
		"message":       "password reset; all sessions were revoked",
	})
}

func (s *Server) handleAuthSessions(w http.ResponseWriter, r *http.Request) {
	if s.opts.Store == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "accounts are disabled in this process", nil)
		return
	}
	p := principalFrom(r)
	if p.UserID == 0 {
		writeError(w, http.StatusForbidden, "permission_denied", "a user session is required", nil)
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := s.opts.Store.ListSessions(r.Context(), p.UserID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
			return
		}
		out := make([]map[string]any, 0, len(items))
		for _, v := range items {
			if v.Revoked || v.ExpiresAt <= time.Now().Unix() {
				continue
			}
			out = append(out, map[string]any{
				"id":         v.ID,
				"current":    v.ID == p.SessionID,
				"created_at": v.CreatedAt,
				"last_seen":  v.LastSeen,
				"expires_at": v.ExpiresAt,
				"ip":         v.IP,
				"user_agent": v.UserAgent,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": out})
	case http.MethodDelete:
		if !requireScope(w, r, scopeWrite) {
			return
		}
		if err := s.opts.Store.RevokeUserSessions(r.Context(), p.UserID, p.SessionID); err != nil {
			writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
			return
		}
		s.audit(r, p.Name, "auth.sessions_revoke", "user/"+p.Name, "all other sessions revoked")
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	default:
		requireMethod(w, r, http.MethodGet, http.MethodDelete)
	}
}

func (s *Server) handleAuthSessionDelete(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodDelete) {
		return
	}
	if s.opts.Store == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "accounts are disabled in this process", nil)
		return
	}
	p := principalFrom(r)
	if p.UserID == 0 {
		writeError(w, http.StatusForbidden, "permission_denied", "a user session is required", nil)
		return
	}
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid_argument", "session id is required", nil)
		return
	}
	items, err := s.opts.Store.ListSessions(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	found := false
	for _, v := range items {
		if v.ID == id {
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "resource_not_found", "session not found", nil)
		return
	}
	if err := s.opts.Store.RevokeSession(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	s.audit(r, p.Name, "auth.session_revoke", "session/"+id, "session revoked")
	if id == p.SessionID {
		clearSessionCookies(w)
	}
	w.WriteHeader(http.StatusNoContent)
}
