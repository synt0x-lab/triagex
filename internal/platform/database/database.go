// Package database manages the MySQL connection pool and schema migrations.
package database

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/triagex/internal/config"
)

// DSN builds a MySQL data source name from the configuration.
//
// The connection always uses UTC, utf8mb4 and parses DATETIME values into time.Time.
// Multi-statement execution is disabled to reduce the impact of SQL injection.
func DSN(cfg config.DatabaseConfig) string {
	mc := mysql.NewConfig()
	mc.User = cfg.User
	mc.Passwd = cfg.Password
	mc.Net = "tcp"
	mc.Addr = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	mc.DBName = cfg.Name
	mc.TLSConfig = cfg.TLS
	mc.ParseTime = true
	mc.Loc = time.UTC
	mc.Collation = "utf8mb4_0900_ai_ci"
	mc.Timeout = cfg.ConnectTimeout
	mc.MultiStatements = false
	// UPDATE reports matched rather than changed rows, so "0 rows affected" reliably
	// means "not found" even when an update writes the values a row already has.
	mc.ClientFoundRows = true
	mc.Params = map[string]string{
		// Strict mode: reject invalid or truncated data instead of silently adjusting it.
		"sql_mode":  "'STRICT_ALL_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'",
		"time_zone": "'+00:00'",
	}
	return mc.FormatDSN()
}

// Open creates a connection pool and verifies connectivity.
func Open(ctx context.Context, cfg config.DatabaseConfig) (*sql.DB, error) {
	db, err := sql.Open("mysql", DSN(cfg))
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	db.SetMaxOpenConns(cfg.MaxOpenConns)
	db.SetMaxIdleConns(cfg.MaxIdleConns)
	db.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	db.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)

	pingCtx, cancel := context.WithTimeout(ctx, cfg.ConnectTimeout)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connecting to database %s:%d: %w", cfg.Host, cfg.Port, err)
	}

	return db, nil
}
