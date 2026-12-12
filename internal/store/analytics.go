package store

import (
	"archive/tar"
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/jvehent/netsec-observatory/internal/model"
)

func escapeSQLiteLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// OpenAttachedReader opens a strictly read-only (`query_only=ON`) SQLite connection to the selected
// `scans_<shardKey>.db` (or `:memory:` if no scans shard exists yet) with `pki.db` attached as `pki`
// and `state.db` attached as `state`. Rejects invalid or non-existent shard keys to prevent path traversal
// and arbitrary `.db` file creation.
func (m *Manager) OpenAttachedReader(shardKey string) (*sql.DB, error) {
	shardKey = strings.TrimSpace(shardKey)
	keys := m.ListShardKeys()
	mainPath := ":memory:"
	if shardKey != "" {
		if err := ValidateShardKey(shardKey); err != nil {
			return nil, err
		}
		if !m.HasShard(shardKey) {
			return nil, fmt.Errorf("shard %q does not exist", shardKey)
		}
		mainPath = m.ShardPath(shardKey)
	} else if len(keys) > 0 {
		mainPath = m.ShardPath(keys[len(keys)-1])
	}

	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(15000)&_pragma=temp_store(MEMORY)", mainPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)

	if mainPath == ":memory:" {
		if _, err := db.Exec(scansShardSchema); err != nil {
			_ = db.Close()
			return nil, err
		}
	}

	escapedPKI := strings.ReplaceAll(m.PKIPath(), "'", "''")
	if _, err := db.Exec(fmt.Sprintf("ATTACH DATABASE '%s' AS pki;", escapedPKI)); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("attach pki.db: %w", err)
	}
	escapedState := strings.ReplaceAll(filepath.Join(m.dataDir, "state.db"), "'", "''")
	if _, err := db.Exec(fmt.Sprintf("ATTACH DATABASE '%s' AS state;", escapedState)); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("attach state.db: %w", err)
	}
	// Enforce read-only execution across main, pki, and state databases!
	if _, err := db.Exec("PRAGMA query_only = ON;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("set query_only: %w", err)
	}
	return db, nil
}

// QueryTable holds tabular columns and stringified rows returned by `ExecuteQuery`.
type QueryTable struct {
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
}

// ExecuteQuery executes an arbitrary read query with `pki` and `state` attached and returns tabular results.
func (m *Manager) ExecuteQuery(ctx context.Context, shardKey string, sqlQuery string, args ...any) (*QueryTable, error) {
	db, err := m.OpenAttachedReader(shardKey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()

	rows, err := db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	out := &QueryTable{Columns: cols}
	rawVals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range rawVals {
		ptrs[i] = &rawVals[i]
	}

	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make([]string, len(cols))
		for i, v := range rawVals {
			switch tv := v.(type) {
			case nil:
				row[i] = ""
			case []byte:
				row[i] = string(tv)
			default:
				row[i] = fmt.Sprint(tv)
			}
		}
		out.Rows = append(out.Rows, row)
	}
	return out, rows.Err()
}

// CertPathEdge represents one link in the `pki.db` CA trust path graph (`netsecobs paths`).
type CertPathEdge struct {
	Depth       int    `json:"depth"`
	ChildSHA256 string `json:"child_sha256"`
	ChildCN     string `json:"child_cn"`
	ParentSHA256 string `json:"parent_sha256"`
	ParentCN    string `json:"parent_cn"`
	ParentOrg   string `json:"parent_org"`
	ParentIsRoot bool  `json:"parent_is_root"`
}

// TraceCertPaths runs a recursive CTE upward from certSHA256 (prefix or full hex) across `cert_edges` in `pki.db`.
func (m *Manager) TraceCertPaths(ctx context.Context, certSHA256Prefix string) ([]CertPathEdge, error) {
	prefix := escapeSQLiteLike(strings.ToLower(strings.TrimSpace(certSHA256Prefix))) + "%"
	rows, err := m.pkiDB.reader.QueryContext(ctx, `
		WITH RECURSIVE upward(depth, child_id, parent_id, visited) AS (
			SELECT 1, e.child_cert_id, e.parent_cert_id, printf(',%d,%d,', e.child_cert_id, e.parent_cert_id)
			FROM cert_edges e
			JOIN certificates c ON c.id = e.child_cert_id
			WHERE c.sha256 LIKE ? ESCAPE '\'
			UNION ALL
			SELECT u.depth + 1, e.child_cert_id, e.parent_cert_id, u.visited || printf('%d,', e.parent_cert_id)
			FROM upward u
			JOIN cert_edges e ON e.child_cert_id = u.parent_id
			WHERE u.depth < 8 AND instr(u.visited, printf(',%d,', e.parent_cert_id)) = 0
		)
		SELECT DISTINCT u.depth, c1.sha256, c1.subject_cn, c2.sha256, c2.subject_cn, c2.subject_org, c2.is_self_signed
		FROM upward u
		JOIN certificates c1 ON c1.id = u.child_id
		JOIN certificates c2 ON c2.id = u.parent_id
		ORDER BY u.depth ASC
	`, prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CertPathEdge
	for rows.Next() {
		var e CertPathEdge
		var selfSigned int
		if err := rows.Scan(&e.Depth, &e.ChildSHA256, &e.ChildCN, &e.ParentSHA256, &e.ParentCN, &e.ParentOrg, &selfSigned); err != nil {
			return nil, err
		}
		e.ParentIsRoot = selfSigned == 1
		out = append(out, e)
	}
	return out, rows.Err()
}

// IssuerEECount summarizes how many distinct subscriber (end-entity) certificates sit below a CA in `pki.db`.
type IssuerEECount struct {
	CertSHA256     string `json:"cert_sha256"`
	SubjectCN      string `json:"subject_cn"`
	SubjectOrg     string `json:"subject_org"`
	IsSelfSigned   bool   `json:"is_self_signed"`
	EndEntityCount int64  `json:"end_entity_count"`
}

// ComputeIssuerEECounts traverses `cert_edges` downward in `pki.db` to count distinct end-entity (`is_ca=0`)
// subscriber certificates anchored under each CA (or a specific CA SHA-256 prefix).
func (m *Manager) ComputeIssuerEECounts(ctx context.Context, caSHA256Prefix string, limit int) ([]IssuerEECount, error) {
	if limit <= 0 {
		limit = 50
	}
	filter := "%"
	if strings.TrimSpace(caSHA256Prefix) != "" {
		filter = escapeSQLiteLike(strings.ToLower(strings.TrimSpace(caSHA256Prefix))) + "%"
	}
	rows, err := m.pkiDB.reader.QueryContext(ctx, `
		WITH RECURSIVE downward(root_ca_id, current_id, depth, visited) AS (
			SELECT c.id, c.id, 0, printf(',%d,', c.id)
			FROM certificates c
			WHERE (c.is_ca = 1 OR c.id IN (SELECT parent_cert_id FROM cert_edges))
			  AND c.sha256 LIKE ? ESCAPE '\'
			UNION ALL
			SELECT d.root_ca_id, e.child_cert_id, d.depth + 1, d.visited || printf('%d,', e.child_cert_id)
			FROM downward d
			JOIN cert_edges e ON e.parent_cert_id = d.current_id
			WHERE d.depth < 6 AND instr(d.visited, printf(',%d,', e.child_cert_id)) = 0
		)
		SELECT ca.sha256, ca.subject_cn, ca.subject_org, ca.is_self_signed,
		       COUNT(DISTINCT CASE WHEN ee.is_ca = 0 AND ee.id != ca.id THEN ee.id END) AS ee_cnt
		FROM downward d
		JOIN certificates ca ON ca.id = d.root_ca_id
		JOIN certificates ee ON ee.id = d.current_id
		GROUP BY ca.id
		HAVING ee_cnt > 0
		ORDER BY ee_cnt DESC, ca.subject_cn ASC
		LIMIT ?
	`, filter, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []IssuerEECount
	for rows.Next() {
		var r IssuerEECount
		var ss int
		if err := rows.Scan(&r.CertSHA256, &r.SubjectCN, &r.SubjectOrg, &ss, &r.EndEntityCount); err != nil {
			return nil, err
		}
		r.IsSelfSigned = ss == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

// RawChainRecord holds a verbatim raw certificate chain fetched from `pki.db`.
type RawChainRecord struct {
	ID             int64  `json:"id"`
	ChainSHA256    string `json:"chain_sha256"`
	CertCount      int    `json:"cert_count"`
	RawChainPEM    string `json:"raw_chain_pem"`
	RawWireCertMsg []byte `json:"raw_wire_cert_msg,omitempty"`
	FirstSeen      string `json:"first_seen"`
	LastSeen       string `json:"last_seen"`
}

// GetRawChain looks up a verbatim raw chain by `chain_sha256` prefix or domain name.
func (m *Manager) GetRawChain(ctx context.Context, query string, shardKey string) (*RawChainRecord, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, fmt.Errorf("empty chain query")
	}
	var rec RawChainRecord
	err := m.pkiDB.reader.QueryRowContext(ctx, `
		SELECT id, chain_sha256, cert_count, raw_chain_pem, raw_wire_cert_msg, first_seen, last_seen
		FROM certificate_chains
		WHERE chain_sha256 LIKE ? ESCAPE '\'
		LIMIT 1
	`, escapeSQLiteLike(strings.ToLower(q))+"%").Scan(
		&rec.ID, &rec.ChainSHA256, &rec.CertCount, &rec.RawChainPEM, &rec.RawWireCertMsg, &rec.FirstSeen, &rec.LastSeen,
	)
	if err == nil {
		return &rec, nil
	}

	// Otherwise look up latest scan for domain `q` in the attached shard!
	db, oErr := m.OpenAttachedReader(shardKey)
	if oErr != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()

	err = db.QueryRowContext(ctx, `
		SELECT cc.id, cc.chain_sha256, cc.cert_count, cc.raw_chain_pem, cc.raw_wire_cert_msg, cc.first_seen, cc.last_seen
		FROM scans s
		JOIN pki.certificate_chains cc ON cc.id = s.primary_chain_id
		WHERE s.target_domain = ?
		ORDER BY s.id DESC
		LIMIT 1
	`, strings.ToLower(q)).Scan(
		&rec.ID, &rec.ChainSHA256, &rec.CertCount, &rec.RawChainPEM, &rec.RawWireCertMsg, &rec.FirstSeen, &rec.LastSeen,
	)
	if err != nil {
		return nil, fmt.Errorf("no raw certificate chain found for %q", query)
	}
	return &rec, nil
}

// ExportRawChains exports verbatim `.pem` and `.wire.bin` chains from `pki.db` to either a directory
// or a `.tar.zst` archive (when destPath ends with `.tar.zst` or `.tzst`).
func (m *Manager) ExportRawChains(ctx context.Context, destPath string, limit int) (int, error) {
	q := `SELECT chain_sha256, raw_chain_pem, raw_wire_cert_msg FROM certificate_chains ORDER BY id ASC`
	var args []any
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := m.pkiDB.reader.QueryContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	isTarZst := strings.HasSuffix(strings.ToLower(destPath), ".tar.zst") || strings.HasSuffix(strings.ToLower(destPath), ".tzst")
	count := 0

	if isTarZst {
		if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil {
			return 0, err
		}
		f, err := os.Create(destPath)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		zw, err := zstdNewStreamWriter(f)
		if err != nil {
			return 0, err
		}
		tw := tar.NewWriter(zw)

		for rows.Next() {
			var sha, pemStr string
			var wire []byte
			if err := rows.Scan(&sha, &pemStr, &wire); err != nil {
				_ = tw.Close()
				_ = zw.Close()
				return count, err
			}
			if !model.IsValidSHA256Hex(sha) {
				continue
			}
			pemBytes := []byte(pemStr)
			if err := tw.WriteHeader(&tar.Header{Name: sha + ".pem", Mode: 0644, Size: int64(len(pemBytes))}); err != nil {
				return count, err
			}
			if _, err := tw.Write(pemBytes); err != nil {
				return count, err
			}
			if len(wire) > 0 {
				if err := tw.WriteHeader(&tar.Header{Name: sha + ".wire.bin", Mode: 0644, Size: int64(len(wire))}); err != nil {
					return count, err
				}
				if _, err := tw.Write(wire); err != nil {
					return count, err
				}
			}
			count++
		}
		if err := tw.Close(); err != nil {
			return count, err
		}
		if err := zw.Close(); err != nil {
			return count, err
		}
		return count, rows.Err()
	}

	if err := os.MkdirAll(destPath, 0755); err != nil {
		return 0, err
	}
	for rows.Next() {
		var sha, pemStr string
		var wire []byte
		if err := rows.Scan(&sha, &pemStr, &wire); err != nil {
			return count, err
		}
		if !model.IsValidSHA256Hex(sha) {
			continue
		}
		if err := os.WriteFile(filepath.Join(destPath, sha+".pem"), []byte(pemStr), 0644); err != nil {
			return count, err
		}
		if len(wire) > 0 {
			if err := os.WriteFile(filepath.Join(destPath, sha+".wire.bin"), wire, 0644); err != nil {
				return count, err
			}
		}
		count++
	}
	return count, rows.Err()
}

func zstdNewStreamWriter(w io.Writer) (io.WriteCloser, error) {
	// Reuse klauspost/compress/zstd streaming writer
	return newZstdWriteCloser(w)
}
