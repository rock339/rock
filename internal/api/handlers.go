package api

import (
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/rockproxy/rock/internal/auth"
	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/domain"
	"github.com/rockproxy/rock/internal/policy"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

// ---- config sources -------------------------------------------------------

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if s.opts.ConfigPath == "" {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "no config source is attached", nil)
		return
	}
	content, err := os.ReadFile(s.opts.ConfigPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "read config: "+err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"revision": s.revision(),
		"path":     s.opts.ConfigPath,
		"sources": []map[string]any{{
			"id":       "main",
			"path":     s.opts.ConfigPath,
			"revision": s.revision(),
			"content":  string(content),
		}},
	})
}

func (s *Server) handleConfigSource(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("id") != "main" {
		writeError(w, http.StatusNotFound, "resource_not_found", "unknown config source", nil)
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.handleConfig(w, r)
	case http.MethodPut:
		if !requireScope(w, r, scopeWrite) {
			return
		}
		if !s.opts.ConfigWrite || s.opts.WriteConfig == nil {
			writeError(w, http.StatusForbidden, "permission_denied",
				"config_write is disabled (api.config_write=false)", nil)
			return
		}
		ifMatch := r.Header.Get("If-Match")
		if ifMatch == "" {
			writeError(w, http.StatusConflict, "state_conflict",
				"If-Match with the current revision is required", map[string]any{"current_revision": s.revision()})
			return
		}
		if ifMatch != s.revision() {
			writeError(w, http.StatusConflict, "state_conflict",
				"config revision changed; reload before writing", map[string]any{"current_revision": s.revision()})
			return
		}
		body := readBody(w, r, 1<<20)
		if body == nil {
			return
		}
		if err := s.opts.WriteConfig(string(body)); err != nil {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error(), nil)
			return
		}
		p := principalFrom(r)
		s.audit(r, p.Name, "config.write", "config/main", "config written and reloaded")
		s.events.Publish("config.write", map[string]any{"revision": s.revision(), "by": p.Name})
		writeJSON(w, http.StatusOK, map[string]any{"revision": s.revision(), "applied": true})
	default:
		requireMethod(w, r, http.MethodGet, http.MethodPut)
	}
}

func (s *Server) handleConfigValidate(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.opts.ValidateConfig == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "config validation is not attached", nil)
		return
	}
	var body struct {
		Content string `json:"content"`
		Source  string `json:"source"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if len(body.Content) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_argument", "content is required", nil)
		return
	}
	if err := s.opts.ValidateConfig(body.Content); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error(),
			map[string]any{"source": body.Source})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true})
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.opts.Reload == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "reload is not available in this process", nil)
		return
	}
	op := &Operation{
		ID:        newOperationID(),
		Kind:      "reload",
		Status:    "running",
		StartedAt: time.Now().Unix(),
	}
	err := s.opts.Reload()
	op.EndedAt = time.Now().Unix()
	op.Revision = s.revision()
	p := principalFrom(r)
	if err != nil {
		op.Status = "failed"
		op.Error = err.Error()
		s.setLastOp(op)
		s.audit(r, p.Name, "operations.reload_failed", "config/main", err.Error())
		s.events.Publish("config.reload_failed", map[string]any{"error": err.Error(), "by": p.Name})
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error(), op)
		return
	}
	op.Status = "done"
	s.setLastOp(op)
	s.audit(r, p.Name, "operations.reload", "config/main", "revision "+op.Revision)
	s.events.Publish("config.reload", map[string]any{"revision": op.Revision, "by": p.Name})
	writeJSON(w, http.StatusOK, op)
}

func (s *Server) setLastOp(op *Operation) {
	s.opMu.Lock()
	s.lastOp = op
	s.opMu.Unlock()
}

func (s *Server) handleOperation(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	s.opMu.Lock()
	op := s.lastOp
	s.opMu.Unlock()
	if op == nil || op.ID != r.PathValue("id") {
		writeError(w, http.StatusNotFound, "resource_not_found", "operation not found", nil)
		return
	}
	writeJSON(w, http.StatusOK, op)
}

func newOperationID() string {
	tok, err := auth.RandomToken(8)
	if err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return tok
}

func readBody(w http.ResponseWriter, r *http.Request, max int64) []byte {
	if r.Body == nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "a request body is required", nil)
		return nil
	}
	defer func() { _ = r.Body.Close() }()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 32*1024)
	var total int64
	for {
		n, err := r.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		total += int64(n)
		if total > max {
			writeError(w, http.StatusRequestEntityTooLarge, "invalid_argument", "request body too large", nil)
			return nil
		}
		if err != nil {
			break
		}
	}
	if len(buf) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_argument", "a request body is required", nil)
		return nil
	}
	return buf
}

// ---- rules / trace --------------------------------------------------------

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if s.opts.Artifact == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "no compiled policy is attached", nil)
		return
	}
	art := s.opts.Artifact()
	if art == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "no compiled policy is attached", nil)
		return
	}
	lpm := make([]map[string]any, 0, len(art.LPM))
	for i, set := range art.LPM {
		prefixes := make([]string, 0, len(set.Prefixes))
		for _, p := range set.Prefixes {
			prefixes = append(prefixes, p.String())
		}
		lpm = append(lpm, map[string]any{"index": i, "prefixes": prefixes})
	}
	domains := make([]map[string]any, 0, len(art.Domains))
	for _, d := range art.Domains {
		domains = append(domains, map[string]any{"bitmap_index": d.RuleIndex, "patterns": d.Patterns})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"revision":     s.revision(),
		"outbounds":    art.Outbounds,
		"rules":        compiler.Describe(art),
		"lpm":          lpm,
		"domains":      domains,
		"rule_count":   art.RuleCount(),
		"prefix_count": art.PrefixCount(),
		"warnings":     art.Warnings,
	})
}

func (s *Server) handleTrace(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.opts.Artifact == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "no compiled policy is attached", nil)
		return
	}
	art := s.opts.Artifact()
	if art == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "no compiled policy is attached", nil)
		return
	}
	var body struct {
		SourceIP   string `json:"sip"`
		DestIP     string `json:"dip"`
		SourcePort int    `json:"sport"`
		DestPort   int    `json:"dport"`
		Protocol   string `json:"proto"`
		Domain     string `json:"domain"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	sip, err1 := netip.ParseAddr(strings.TrimSpace(body.SourceIP))
	dip, err2 := netip.ParseAddr(strings.TrimSpace(body.DestIP))
	if err1 != nil || err2 != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "sip and dip must be IP addresses", nil)
		return
	}
	if body.SourcePort < 0 || body.SourcePort > 65535 || body.DestPort < 0 || body.DestPort > 65535 {
		writeError(w, http.StatusBadRequest, "invalid_argument", "ports must be between 0 and 65535", nil)
		return
	}
	proto := strings.ToLower(body.Protocol)
	if proto == "" {
		proto = "tcp"
	}
	pkt := policy.Packet{
		Sip: sip, Dip: dip, Sport: uint16(body.SourcePort), Dport: uint16(body.DestPort),
		IPVer: 4,
	}
	if sip.Is6() || dip.Is6() {
		pkt.IPVer = 6
	}
	switch proto {
	case "tcp":
		pkt.L4Proto = ebpfabi.L4ProtoTCP
	case "udp":
		pkt.L4Proto = ebpfabi.L4ProtoUDP
	default:
		writeError(w, http.StatusBadRequest, "invalid_argument", "proto must be tcp or udp", nil)
		return
	}
	// Resolve the domain() bitmap for dip: an explicit domain simulates a DNS
	// answer; otherwise use what the live DNS cache projected into the kernel.
	var bits ebpfabi.DomainBitmap
	domainSource := "none"
	if name := strings.TrimSuffix(strings.TrimSpace(body.Domain), "."); name != "" {
		matcher, err := domain.Build(art.Domains)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error(), nil)
			return
		}
		copy(bits[:], matcher.Bitmap(name))
		domainSource = "request"
	} else if s.opts.DNS != nil && s.opts.DNS.Cache != nil {
		if b, ok := s.opts.DNS.Cache.DomainBitmapForIP(dip); ok {
			bits = ebpfabi.DomainBitmap(b)
			domainSource = "cache"
		}
	}
	pkt.DomainBits = &bits
	res := policy.EvaluateNamed(art, pkt)
	outboundName := res.OutboundName
	if res.Unknown {
		outboundName = "unknown"
	}
	domainBits := make([]int, 0)
	for wi, word := range bits {
		for b := 0; b < 32; b++ {
			if word&(uint32(1)<<uint(b)) != 0 {
				domainBits = append(domainBits, wi*32+b)
			}
		}
	}
	resp := map[string]any{
		"matched":       res.Matched && !res.Unknown,
		"outbound":      outboundName,
		"outbound_id":   res.Outbound,
		"mark":          res.Mark,
		"rule_index":    res.RuleIndex,
		"set_index":     res.SetIndex,
		"unknown":       res.Unknown,
		"domain_source": domainSource,
		"domain_bits":   domainBits,
	}
	if res.Unknown {
		resp["reason"] = res.Reason
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---- connections / flows --------------------------------------------------

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if s.opts.Connections == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "connection tracking is not available", nil)
		return
	}
	limit := queryInt(r, "limit", 50)
	if limit < 1 || limit > 200 {
		limit = 50
	}
	offset := queryInt(r, "cursor", 0)
	if offset < 0 {
		offset = 0
	}
	all := s.opts.Connections()
	if offset > len(all) {
		offset = len(all)
	}
	end := offset + limit
	if end > len(all) {
		end = len(all)
	}
	next := ""
	if end < len(all) {
		next = strconv.Itoa(end)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": all[offset:end], "next_cursor": next})
}

func (s *Server) handleConnectionClose(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodDelete) {
		return
	}
	writeError(w, http.StatusNotImplemented, "capability_not_supported",
		"closing an individual connection is not implemented in v1", map[string]any{"id": r.PathValue("id")})
}

func (s *Server) handleFlows(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	writeError(w, http.StatusNotImplemented, "capability_not_supported", "flow sampling is not implemented in v1", nil)
}

// ---- DNS ------------------------------------------------------------------

var dnsQueryTypes = map[string]uint16{
	"a": mdns.TypeA, "aaaa": mdns.TypeAAAA, "cname": mdns.TypeCNAME,
	"https": mdns.TypeHTTPS, "txt": mdns.TypeTXT, "mx": mdns.TypeMX,
	"ns": mdns.TypeNS, "ptr": mdns.TypePTR, "srv": mdns.TypeSRV,
	"soa": mdns.TypeSOA, "any": mdns.TypeANY,
}

func (s *Server) handleDNSCache(w http.ResponseWriter, r *http.Request) {
	if s.opts.DNS == nil || s.opts.DNS.Cache == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "DNS is not running in this process", nil)
		return
	}
	switch r.Method {
	case http.MethodGet:
		limit := queryInt(r, "limit", 200)
		if limit < 1 || limit > 4096 {
			limit = 200
		}
		entries := s.opts.DNS.Cache.Entries()
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].Name == entries[j].Name {
				return entries[i].QType < entries[j].QType
			}
			return entries[i].Name < entries[j].Name
		})
		items := make([]map[string]any, 0, len(entries))
		for i, e := range entries {
			if i >= limit {
				break
			}
			ips := make([]string, 0, len(e.IPs))
			for _, ip := range e.IPs {
				ips = append(ips, ip.String())
			}
			item := map[string]any{
				"name":       e.Name,
				"type":       mdns.TypeToString[e.QType],
				"qtype":      e.QType,
				"ips":        ips,
				"stored_at":  e.Stored.Unix(),
				"expires_at": e.Expiry.Unix(),
				"refreshing": e.Refreshing,
				"ttl_left":   int(time.Until(e.Expiry).Seconds()),
			}
			if len(e.Bitmap) > 0 {
				bits := make([]int, 0)
				for i, word := range e.Bitmap {
					for b := 0; b < 32; b++ {
						if word&(1<<uint(b)) != 0 {
							bits = append(bits, i*32+b)
						}
					}
				}
				item["bitmap_bits"] = bits
			}
			items = append(items, item)
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(entries)})
	case http.MethodDelete:
		if !requireScope(w, r, scopeWrite) {
			return
		}
		n := s.opts.DNS.Cache.Flush()
		p := principalFrom(r)
		s.audit(r, p.Name, "dns.cache_flush", "dns/cache", "flushed "+strconv.Itoa(n)+" entries")
		s.events.Publish("dns.cache_flush", map[string]any{"entries": n, "by": p.Name})
		writeJSON(w, http.StatusOK, map[string]any{"flushed": n})
	default:
		requireMethod(w, r, http.MethodGet, http.MethodDelete)
	}
}

func (s *Server) handleDNSQuery(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.opts.DNS == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "DNS is not running in this process", nil)
		return
	}
	var body struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Upstream string `json:"upstream"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	name := strings.TrimSuffix(strings.TrimSpace(body.Name), ".")
	if name == "" {
		writeError(w, http.StatusBadRequest, "invalid_argument", "name is required", nil)
		return
	}
	if _, ok := mdns.IsDomainName(mdns.Fqdn(name)); !ok {
		writeError(w, http.StatusBadRequest, "invalid_argument", "name is not a valid domain", nil)
		return
	}
	qtype := mdns.TypeA
	if body.Type != "" {
		t, ok := dnsQueryTypes[strings.ToLower(body.Type)]
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_argument", "unsupported query type", nil)
			return
		}
		qtype = t
	}
	req := new(mdns.Msg)
	req.SetQuestion(mdns.Fqdn(name), qtype)
	if body.Upstream != "" {
		up := s.opts.DNS.UpstreamSnapshot()
		found := false
		for _, n := range up {
			if n == body.Upstream {
				found = true
				break
			}
		}
		if !found {
			writeError(w, http.StatusBadRequest, "invalid_argument", "unknown upstream", nil)
			return
		}
	}
	// An explicit upstream bypasses request routing but still applies response
	// routing; otherwise the routing table decides.
	var resp *mdns.Msg
	var upstream string
	var err error
	if body.Upstream != "" {
		resp, upstream, err = s.opts.DNS.QueryUpstream(r.Context(), req, body.Upstream)
	} else {
		resp, upstream, err = s.opts.DNS.Query(r.Context(), req)
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "internal", err.Error(), map[string]any{"upstream": upstream})
		return
	}
	if resp == nil {
		writeError(w, http.StatusForbidden, "permission_denied", "the DNS routing table rejected this name", nil)
		return
	}
	answers := make([]string, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		answers = append(answers, rr.String())
	}
	ips := make([]string, 0)
	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *mdns.A:
			ips = append(ips, v.A.String())
		case *mdns.AAAA:
			ips = append(ips, v.AAAA.String())
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":     name,
		"type":     mdns.TypeToString[qtype],
		"upstream": upstream,
		"rcode":    mdns.RcodeToString[resp.Rcode],
		"answers":  answers,
		"ips":      ips,
	})
}

func (s *Server) handleDNSUpstreams(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if s.opts.DNS == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "DNS is not running in this process", nil)
		return
	}
	view := s.loadSettings(r.Context())
	names := make([]string, 0, len(view.DNS.Upstreams))
	for n := range view.DNS.Upstreams {
		names = append(names, n)
	}
	sort.Strings(names)
	items := make([]map[string]any, 0, len(names))
	for _, name := range names {
		raw := view.DNS.Upstreams[name]
		scheme := raw
		if i := strings.Index(raw, "://"); i > 0 {
			scheme = raw[:i]
		}
		items = append(items, map[string]any{
			"name":   name,
			"url":    raw,
			"scheme": scheme,
			"health": "unknown",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// ---- audit / tokens -------------------------------------------------------

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if s.opts.Store == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "audit needs the account store", nil)
		return
	}
	limit, before, err := pagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error(), nil)
		return
	}
	records, err := s.opts.Store.ListAudit(r.Context(), limit, before, r.URL.Query().Get("action"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	next := ""
	if len(records) == limit && len(records) > 0 {
		next = strconv.FormatInt(records[len(records)-1].ID, 10)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": records, "next_cursor": next})
}

func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request) {
	if s.opts.Store == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "API tokens need the account store", nil)
		return
	}
	p := principalFrom(r)
	if p.UserID == 0 {
		writeError(w, http.StatusForbidden, "permission_denied", "API tokens belong to an account session", nil)
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := s.opts.Store.ListTokens(r.Context(), p.UserID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	case http.MethodPost:
		if !requireScope(w, r, scopeWrite) {
			return
		}
		var body struct {
			Name  string `json:"name"`
			Scope string `json:"scope"`
		}
		if !decodeJSON(w, r, &body) {
			return
		}
		name := strings.TrimSpace(body.Name)
		if name == "" || len(name) > 64 {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "token name must be 1-64 characters", nil)
			return
		}
		scope, ok := parseScope(body.Scope)
		if body.Scope == "" {
			scope, ok = scopeRead, true
		}
		if !ok {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "scope must be read, write or admin", nil)
			return
		}
		if scope > p.Scope {
			writeError(w, http.StatusForbidden, "permission_denied", "cannot mint a token with a broader scope", nil)
			return
		}
		plain, err := auth.RandomToken(24)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
			return
		}
		id := newOperationID()
		if err := s.opts.Store.CreateToken(r.Context(), id, p.UserID, name, scope.String(),
			auth.HashToken(plain), time.Now().Unix()); err != nil {
			writeError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
			return
		}
		s.audit(r, p.Name, "token.create", "token/"+name, "scope "+scope.String())
		s.events.Publish("token.create", map[string]any{"name": name, "scope": scope.String(), "by": p.Name})
		writeJSON(w, http.StatusCreated, map[string]any{
			"id":      id,
			"name":    name,
			"scope":   scope.String(),
			"token":   plain,
			"message": "the token is shown only once",
		})
	case http.MethodDelete:
		if !requireScope(w, r, scopeWrite) {
			return
		}
		id := r.URL.Query().Get("id")
		if id == "" {
			writeError(w, http.StatusBadRequest, "invalid_argument", "id query parameter is required", nil)
			return
		}
		if err := s.opts.Store.DeleteToken(r.Context(), p.UserID, id); err != nil {
			writeError(w, http.StatusNotFound, "resource_not_found", "token not found", nil)
			return
		}
		s.audit(r, p.Name, "token.delete", "token/"+id, "token revoked")
		w.WriteHeader(http.StatusNoContent)
	default:
		requireMethod(w, r, http.MethodGet, http.MethodPost, http.MethodDelete)
	}
}

func (s *Server) handleTokenDelete(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodDelete) {
		return
	}
	if s.opts.Store == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "API tokens need the account store", nil)
		return
	}
	p := principalFrom(r)
	if p.UserID == 0 {
		writeError(w, http.StatusForbidden, "permission_denied", "API tokens belong to an account session", nil)
		return
	}
	id := r.PathValue("id")
	if err := s.opts.Store.DeleteToken(r.Context(), p.UserID, id); err != nil {
		writeError(w, http.StatusNotFound, "resource_not_found", "token not found", nil)
		return
	}
	s.audit(r, p.Name, "token.delete", "token/"+id, "token revoked")
	w.WriteHeader(http.StatusNoContent)
}

// ---- runtime helpers ------------------------------------------------------

func memoryStats() map[string]any {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return map[string]any{
		"alloc_bytes":      m.Alloc,
		"sys_bytes":        m.Sys,
		"heap_alloc_bytes": m.HeapAlloc,
		"heap_sys_bytes":   m.HeapSys,
		"num_gc":           m.NumGC,
		"goroutines":       runtime.NumGoroutine(),
	}
}

func (s *Server) outboundItems() []map[string]any {
	items := []map[string]any{}
	groups := map[string]config.Group{}
	if s.opts.Groups != nil {
		for _, g := range s.opts.Groups() {
			groups[g.Name] = g
		}
	}
	if s.opts.Artifact != nil {
		if art := s.opts.Artifact(); art != nil {
			names := make([]string, 0, len(art.Outbounds))
			for name := range art.Outbounds {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				if g, ok := groups[name]; ok {
					items = append(items, map[string]any{
						"name": name, "id": art.Outbounds[name], "kind": "group",
						"policy": g.Policy, "members": g.Members,
					})
					delete(groups, name)
					continue
				}
				items = append(items, map[string]any{"name": name, "id": art.Outbounds[name], "kind": "outbound"})
			}
		}
	}
	if len(groups) > 0 {
		names := make([]string, 0, len(groups))
		for name := range groups {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			g := groups[name]
			items = append(items, map[string]any{
				"name": g.Name, "kind": "group", "policy": g.Policy, "members": g.Members,
			})
		}
	}
	return items
}
