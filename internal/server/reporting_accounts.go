package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"rbac-go/internal/identity"
	"rbac-go/internal/principal"
)

func reportingAdmin(w http.ResponseWriter, r *http.Request) (identity.User, bool) {
	user, err := identity.Parse(r.Header.Get("X-Rh-Identity"))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return user, false
	}
	if !user.Admin || user.IsServiceAcct {
		writeError(w, http.StatusForbidden, forbiddenDetail)
		return user, false
	}
	return user, true
}

func (s *Server) handleReportingAccountRegister(w http.ResponseWriter, r *http.Request) {
	user, ok := reportingAdmin(w, r)
	if !ok {
		return
	}
	var body principal.ReportingAccount
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil ||
		!validReportingIdentity(body.Issuer, body.Subject, body.ClientID) {
		writeError(w, http.StatusBadRequest, "issuer, subject, and clientId are required")
		return
	}
	if err := ensureTenant(s.db, user.OrgID); err != nil {
		writeStoreError(w, err)
		return
	}
	account, err := principal.RegisterReportingAccount(s.db, user.OrgID, body.Issuer, body.Subject, body.ClientID)
	switch {
	case errors.Is(err, principal.ErrReportingAccountConflict):
		writeError(w, http.StatusConflict, err.Error())
	case err != nil:
		writeStoreError(w, err)
	default:
		writeJSON(w, http.StatusCreated, account)
	}
}

func validReportingIdentity(issuer, subject, clientID string) bool {
	issuerURL, err := url.Parse(issuer)
	if err != nil || issuerURL.Hostname() == "" || (issuerURL.Scheme != "https" && issuerURL.Scheme != "http") ||
		issuerURL.User != nil || issuerURL.RawQuery != "" || issuerURL.Fragment != "" || len(issuer) > 1024 {
		return false
	}
	if strings.ContainsAny(clientID, " ,") {
		return false
	}
	for _, value := range []string{subject, clientID} {
		if value == "" || strings.TrimSpace(value) != value || len(value) > 255 ||
			strings.ContainsAny(value, "\t\n\r\x00") {
			return false
		}
	}
	return true
}

func (s *Server) handleReportingAccountGet(w http.ResponseWriter, r *http.Request) {
	user, ok := reportingAdmin(w, r)
	if !ok {
		return
	}
	account, err := principal.GetReportingAccount(s.db, user.OrgID, r.PathValue("id"))
	if err != nil {
		writeNotFoundOrStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, account)
}

func (s *Server) handleReportingAccountDisable(w http.ResponseWriter, r *http.Request) {
	user, ok := reportingAdmin(w, r)
	if !ok {
		return
	}
	var body struct {
		IsActive *bool `json:"is_active"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil ||
		body.IsActive == nil || *body.IsActive {
		writeError(w, http.StatusBadRequest, "is_active must be false")
		return
	}
	if err := principal.DisableReportingAccount(s.db, user.OrgID, r.PathValue("id")); err != nil {
		writeNotFoundOrStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"is_active": false})
}
