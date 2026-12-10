package principal

import (
	"errors"

	"rbac-go/internal/store"
)

var ErrReportingAccountConflict = errors.New("the Keycloak subject or enabled client ID is already registered")

type ReportingAccount struct {
	ID       string `json:"id"`
	ClientID string `json:"clientId"`
	Issuer   string `json:"issuer"`
	Subject  string `json:"subject"`
	IsActive bool   `json:"is_active"`
}

// RegisterReportingAccount atomically creates a principal and its immutable
// Keycloak binding. A collision rolls back the principal insert.
func RegisterReportingAccount(db *store.DB, orgID, issuer, subject, clientID string) (ReportingAccount, error) {
	tx, err := db.Begin()
	if err != nil {
		return ReportingAccount{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var tenantID int64
	if err := tx.QueryRow(`SELECT id FROM tenants WHERE org_id=?`, orgID).Scan(&tenantID); err != nil {
		return ReportingAccount{}, err
	}
	account := ReportingAccount{ID: store.NewUUID(), ClientID: clientID, Issuer: issuer, Subject: subject, IsActive: true}
	if _, err := tx.Exec(`INSERT INTO principals(uuid, username, type, service_account_id, tenant_id)
		VALUES(?, ?, 'service-account', ?, ?)`, account.ID, "service-account-"+account.ID, clientID, tenantID); err != nil {
		return ReportingAccount{}, err
	}
	result, err := tx.Exec(`INSERT INTO reporting_accounts(principal_id, tenant_id, issuer, subject, active_client_id)
		VALUES((SELECT id FROM principals WHERE uuid=?), ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
		account.ID, tenantID, issuer, subject, clientID)
	if err != nil {
		return ReportingAccount{}, err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return ReportingAccount{}, err
	}
	if rows != 1 {
		return ReportingAccount{}, ErrReportingAccountConflict
	}
	return account, tx.Commit()
}

func GetReportingAccount(db *store.DB, orgID, id string) (ReportingAccount, error) {
	var account ReportingAccount
	var active int
	err := db.QueryRow(`SELECT pr.uuid, pr.service_account_id, ra.issuer, ra.subject, pr.is_active
		FROM reporting_accounts ra JOIN principals pr ON pr.id = ra.principal_id AND pr.tenant_id = ra.tenant_id
		JOIN tenants t ON t.id = ra.tenant_id WHERE t.org_id = ? AND pr.uuid = ?`,
		orgID, id).Scan(&account.ID, &account.ClientID, &account.Issuer, &account.Subject, &active)
	account.IsActive = active == 1
	return account, err
}

// DisableReportingAccount releases the client ID for a new registration while
// retaining the old subject so it cannot be registered again.
func DisableReportingAccount(db *store.DB, orgID, id string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var principalID int64
	if err := tx.QueryRow(`SELECT pr.id FROM reporting_accounts ra
		JOIN principals pr ON pr.id = ra.principal_id AND pr.tenant_id = ra.tenant_id
		JOIN tenants t ON t.id = ra.tenant_id WHERE t.org_id = ? AND pr.uuid = ?`, orgID, id).Scan(&principalID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE principals SET is_active=0 WHERE id=?`, principalID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE reporting_accounts SET active_client_id=NULL WHERE principal_id=?`, principalID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM group_principals WHERE principal_id=?`, principalID); err != nil {
		return err
	}
	return tx.Commit()
}
