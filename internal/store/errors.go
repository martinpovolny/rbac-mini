package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// IsUnavailable reports whether err means the store could not be reached or
// did not answer in time (closed pool, dropped connection, network failure,
// deadline, or PostgreSQL refusing connections right now), as opposed to a
// query that ran and failed. Callers answer 503 for these (retryable) and 500
// for everything else.
//
// The PostgreSQL-specific 57P03 (cannot_connect_now) check lives here, at the
// store boundary, so the HTTP layer stays driver-agnostic.
func IsUnavailable(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, driver.ErrBadConn),
		errors.Is(err, sql.ErrConnDone),
		errors.Is(err, io.EOF),
		errors.Is(err, io.ErrUnexpectedEOF),
		errors.As(err, &netErr),
		errors.As(err, &pgErr) && pgErr.Code == "57P03":
		return true
	}
	// database/sql exports no sentinel for a closed pool.
	return strings.Contains(err.Error(), "sql: database is closed")
}
