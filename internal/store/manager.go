package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	_ "modernc.org/sqlite"

	"github.com/jvehent/netsec-observatory/internal/analyzer"
	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/refsync"
	"github.com/jvehent/netsec-observatory/internal/trustsim"
)

// Options configures the Multi-SQLite Storage Manager.
type Options struct {
	DataDir         string
	RefsDir         string
	MirrorChainsDir string // Optional content-addressed raw chain directory (`<dir>/<ab>/<cd>/<sha256>.pem`)
	EnableChromeAIA bool   // Enable live AIA chasing on Orchestrator ingestion when needed
	RunZLint        bool
}

type sqlitePair struct {
	path   string
	writer *sql.DB // SetMaxOpenConns(1) — serialized single writer per DB file
	reader *sql.DB // SetMaxOpenConns(8) — concurrent WAL readers
}

type cachedChainMeta struct {
	id         int64
	leafCertID int64
	leafSHA256 string
	certIDs    []int64
	certs      []model.ParsedCertificate
	scts       []model.VerifiedSCT
	anomalies  []string
}

// SubmittedItem represents a completed or failed scan observation submitted by a scanner agent or local runner.
type SubmittedItem struct {
	JobID       int64                     `json:"job_id,omitempty"`
	CampaignID  int64                     `json:"campaign_id,omitempty"`
	VantageID   string                    `json:"vantage_id,omitempty"`
	Domain      string                    `json:"domain"`
	Port        int                       `json:"port"`
	TrancoRank  int                       `json:"tranco_rank,omitempty"`
	ScanError   string                    `json:"scan_error,omitempty"`
	Observation *model.RawScanObservation `json:"observation,omitempty"`
}

type batchRequest struct {
	items []SubmittedItem
	done  chan batchResult
}

type batchResult struct {
	scanIDs []int64
	err     error
}

// Manager coordinates `state.db`, `pki.db` (uncompressed raw chains & certs), and monthly `scans_YYYY_MM.db` shards.
type Manager struct {
	opts    Options
	dataDir string

	stateDB *sqlitePair
	pkiDB   *sqlitePair

	shardMu sync.Mutex
	shards  map[string]*sqlitePair // "2026_12" -> *sqlitePair

	stateWriteMu sync.Mutex
	pkiWriteMu   sync.Mutex
	shardWriteMu sync.Mutex

	cacheMu        sync.RWMutex
	certIDBySHA    map[string]int64
	chainMetaBySHA map[string]cachedChainMeta

	refs *refsync.Bundle
	sim  *trustsim.Simulator

	zstdEnc *zstd.Encoder
	zstdDec *zstd.Decoder

	ingestCh chan batchRequest
	closeCh  chan struct{}
	wg       sync.WaitGroup
}

// Open initializes (or opens existing) `state.db`, `pki.db`, and monthly shard management under opts.DataDir.
func Open(opts Options) (*Manager, error) {
	if opts.DataDir == "" {
		opts.DataDir = "./data"
	}
	absDir, err := filepath.Abs(opts.DataDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absDir, 0700); err != nil {
		return nil, fmt.Errorf("store: mkdir %s: %w", absDir, err)
	}
	if opts.MirrorChainsDir != "" {
		if err := os.MkdirAll(opts.MirrorChainsDir, 0700); err != nil {
			return nil, fmt.Errorf("store: mkdir mirror %s: %w", opts.MirrorChainsDir, err)
		}
	}

	var refs *refsync.Bundle
	if opts.RefsDir != "" {
		refs, err = refsync.LoadBundleFromDir(opts.RefsDir)
	} else {
		refs, err = refsync.DefaultBundle()
	}
	if err != nil {
		return nil, fmt.Errorf("store: load refs: %w", err)
	}

	sim, err := trustsim.NewSimulator(trustsim.Options{
		Refs:            refs,
		RunZLint:        opts.RunZLint,
		EnableChromeAIA: opts.EnableChromeAIA,
	})
	if err != nil {
		return nil, fmt.Errorf("store: init trust simulator: %w", err)
	}

	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, err
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(64*1024*1024))
	if err != nil {
		enc.Close()
		return nil, err
	}

	statePair, err := openSQLitePair(filepath.Join(absDir, "state.db"), stateDBSchema)
	if err != nil {
		return nil, fmt.Errorf("store: open state.db: %w", err)
	}
	pkiPair, err := openSQLitePair(filepath.Join(absDir, "pki.db"), pkiDBSchema)
	if err != nil {
		_ = closePair(statePair)
		return nil, fmt.Errorf("store: open pki.db: %w", err)
	}

	m := &Manager{
		opts:           opts,
		dataDir:        absDir,
		stateDB:        statePair,
		pkiDB:          pkiPair,
		shards:         make(map[string]*sqlitePair),
		certIDBySHA:    make(map[string]int64),
		chainMetaBySHA: make(map[string]cachedChainMeta),
		refs:           refs,
		sim:            sim,
		zstdEnc:        enc,
		zstdDec:        dec,
		ingestCh:       make(chan batchRequest, 256),
		closeCh:        make(chan struct{}),
	}

	// Discover any existing scans_YYYY_MM.db shards on disk
	matches, _ := filepath.Glob(filepath.Join(absDir, "scans_*.db"))
	for _, p := range matches {
		base := filepath.Base(p)
		key := strings.TrimSuffix(strings.TrimPrefix(base, "scans_"), ".db")
		if len(key) == 7 && key[4] == '_' {
			if pair, oErr := openSQLitePair(p, scansShardSchema); oErr == nil {
				m.shards[key] = pair
			}
		}
	}

	if err := m.warmPKICaches(); err != nil {
		_ = m.Close()
		return nil, err
	}
	if err := m.syncReferenceTables(); err != nil {
		_ = m.Close()
		return nil, err
	}

	m.wg.Add(1)
	go m.ingestLoop()

	return m, nil
}

func openSQLitePair(dbPath string, ddl string) (*sqlitePair, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(15000)&_pragma=foreign_keys(ON)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-65536)", dbPath)
	writer, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA busy_timeout = 15000;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA temp_store = MEMORY;",
		"PRAGMA cache_size = -65536;",
	}
	for _, p := range pragmas {
		if _, err := writer.Exec(p); err != nil {
			_ = writer.Close()
			return nil, err
		}
	}
	if ddl != "" {
		if _, err := writer.Exec(ddl); err != nil {
			_ = writer.Close()
			return nil, err
		}
	}

	reader, err := sql.Open("sqlite", dsn)
	if err != nil {
		_ = writer.Close()
		return nil, err
	}
	reader.SetMaxOpenConns(8)
	reader.SetMaxIdleConns(4)

	return &sqlitePair{
		path:   dbPath,
		writer: writer,
		reader: reader,
	}, nil
}

func closePair(p *sqlitePair) error {
	if p == nil {
		return nil
	}
	err1 := p.reader.Close()
	err2 := p.writer.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

// Close flushes pending writes and cleanly closes all SQLite database handles.
func (m *Manager) Close() error {
	select {
	case <-m.closeCh:
	default:
		close(m.closeCh)
	}
	m.wg.Wait()

	m.shardMu.Lock()
	for _, sp := range m.shards {
		_ = closePair(sp)
	}
	m.shardMu.Unlock()

	_ = closePair(m.pkiDB)
	_ = closePair(m.stateDB)
	if m.zstdEnc != nil {
		_ = m.zstdEnc.Close()
	}
	if m.zstdDec != nil {
		m.zstdDec.Close()
	}
	return nil
}

// DataDir returns the absolute data directory managed by this store.
func (m *Manager) DataDir() string { return m.dataDir }

// StateReader returns the concurrent reader pool for `state.db`.
func (m *Manager) StateReader() *sql.DB { return m.stateDB.reader }

// PKIReader returns the concurrent reader pool for `pki.db`.
func (m *Manager) PKIReader() *sql.DB { return m.pkiDB.reader }

// PKIPath returns the filesystem path of `pki.db`.
func (m *Manager) PKIPath() string { return m.pkiDB.path }

// Refs returns the loaded reference bundle.
func (m *Manager) Refs() *refsync.Bundle { return m.refs }

// CompressZstd compresses raw bytes using the shared Zstd encoder.
func (m *Manager) CompressZstd(raw []byte) []byte {
	return m.zstdEnc.EncodeAll(raw, make([]byte, 0, len(raw)/3))
}

// DecompressZstd decompresses a Zstd payload with a strict 32 MB output ceiling to prevent decompression bombs.
func (m *Manager) DecompressZstd(compressed []byte) ([]byte, error) {
	const maxDecompressed = 32 * 1024 * 1024
	zr, err := zstd.NewReader(bytes.NewReader(compressed), zstd.WithDecoderMaxMemory(64*1024*1024))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, maxDecompressed+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxDecompressed {
		return nil, fmt.Errorf("zstd payload exceeds %d byte decompression limit", maxDecompressed)
	}
	return out, nil
}

// ValidateShardKey strictly validates a `YYYY_MM` monthly shard key to prevent path traversal and SQLite URI injection.
func ValidateShardKey(key string) error {
	if len(key) != 7 || key[4] != '_' {
		return fmt.Errorf("invalid shard key %q (expected YYYY_MM)", key)
	}
	yr, err1 := strconv.Atoi(key[:4])
	mo, err2 := strconv.Atoi(key[5:7])
	if err1 != nil || err2 != nil || yr < 1970 || yr > 2100 || mo < 1 || mo > 12 {
		return fmt.Errorf("invalid shard key %q (expected YYYY_MM)", key)
	}
	return nil
}

// HasShard reports whether a monthly shard key is currently registered in this store.
func (m *Manager) HasShard(key string) bool {
	m.shardMu.Lock()
	defer m.shardMu.Unlock()
	_, ok := m.shards[key]
	return ok
}

// ListShardKeys returns sorted `YYYY_MM` shard keys currently available on disk.
func (m *Manager) ListShardKeys() []string {
	m.shardMu.Lock()
	defer m.shardMu.Unlock()
	keys := make([]string, 0, len(m.shards))
	for k := range m.shards {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ShardPath returns the validated path to `scans_<key>.db`.
func (m *Manager) ShardPath(key string) string {
	if err := ValidateShardKey(key); err != nil {
		return filepath.Join(m.dataDir, "scans_invalid.db")
	}
	return filepath.Join(m.dataDir, fmt.Sprintf("scans_%s.db", key))
}

// GetOrCreateShard returns (or creates) the monthly `scans_YYYY_MM.db` SQLite pair for t.
func (m *Manager) GetOrCreateShard(t time.Time) (string, *sqlitePair, error) {
	now := time.Now().UTC()
	if t.IsZero() || t.Year() < 2020 || t.After(now.Add(48*time.Hour)) {
		t = now
	}
	key := t.UTC().Format("2006_01")
	return m.GetOrCreateShardByKey(key)
}

// GetOrCreateShardByKey returns (or creates) `scans_<key>.db`.
func (m *Manager) GetOrCreateShardByKey(key string) (string, *sqlitePair, error) {
	if err := ValidateShardKey(key); err != nil {
		return "", nil, err
	}
	m.shardMu.Lock()
	defer m.shardMu.Unlock()
	if sp, ok := m.shards[key]; ok {
		return key, sp, nil
	}
	p := filepath.Join(m.dataDir, fmt.Sprintf("scans_%s.db", key))
	sp, err := openSQLitePair(p, scansShardSchema)
	if err != nil {
		return "", nil, err
	}
	m.shards[key] = sp
	return key, sp, nil
}

func (m *Manager) warmPKICaches() error {
	rows, err := m.pkiDB.reader.Query(`SELECT id, sha256 FROM certificates`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var sha string
		if err := rows.Scan(&id, &sha); err == nil {
			m.certIDBySHA[sha] = id
		}
	}

	cRows, err := m.pkiDB.reader.Query(`
		SELECT cc.id, cc.chain_sha256, COALESCE(cc.leaf_cert_id, 0), cc.cert_ids_json, COALESCE(c.sha256, '')
		FROM certificate_chains cc
		LEFT JOIN certificates c ON c.id = cc.leaf_cert_id
	`)
	if err != nil {
		return err
	}
	defer cRows.Close()
	for cRows.Next() {
		var id, leafID int64
		var sha, idsJSON, leafSHA string
		if err := cRows.Scan(&id, &sha, &leafID, &idsJSON, &leafSHA); err == nil {
			var ids []int64
			_ = json.Unmarshal([]byte(idsJSON), &ids)
			m.chainMetaBySHA[sha] = cachedChainMeta{
				id:         id,
				leafCertID: leafID,
				leafSHA256: leafSHA,
				certIDs:    ids,
			}
		}
	}
	return nil
}

func (m *Manager) syncReferenceTables() error {
	m.pkiWriteMu.Lock()
	defer m.pkiWriteMu.Unlock()

	var count int
	if err := m.pkiDB.writer.QueryRow(`SELECT COUNT(*) FROM root_store_entries`).Scan(&count); err == nil && count > 0 {
		return nil
	}

	tx, err := m.pkiDB.writer.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	rootStmt, err := tx.Prepare(`INSERT OR REPLACE INTO root_store_entries(store, sha256, subject_dn, distrust_after) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer rootStmt.Close()

	for sha, a := range m.refs.ChromeRoots {
		da := ""
		if t := a.EffectiveSCTNotAfter(); t != nil {
			da = t.UTC().Format(time.RFC3339)
		}
		if _, err := rootStmt.Exec("chrome", sha, a.SubjectDN, da); err != nil {
			return err
		}
	}
	for sha, a := range m.refs.FirefoxRoots {
		if !a.IsTrustedForTLS() {
			continue
		}
		da := ""
		if a.ServerDistrustAfter != nil {
			da = a.ServerDistrustAfter.UTC().Format(time.RFC3339)
		}
		if _, err := rootStmt.Exec("firefox", sha, a.SubjectDN, da); err != nil {
			return err
		}
	}

	ctStmt, err := tx.Prepare(`INSERT OR REPLACE INTO ct_logs(log_id_hex, description, operator, state, is_tiled) VALUES (?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer ctStmt.Close()

	for hexID, l := range m.refs.CTLogsByHex {
		tiled := 0
		if l.IsTiled {
			tiled = 1
		}
		if _, err := ctStmt.Exec(hexID, l.Description, l.Operator, l.State, tiled); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// SubmitObservations queues one or more scan observations into the coalescing single-writer pipeline
// and returns the inserted scan IDs once durably committed to WAL.
func (m *Manager) SubmitObservations(ctx context.Context, items []SubmittedItem) ([]int64, error) {
	if len(items) == 0 {
		return nil, nil
	}
	req := batchRequest{
		items: items,
		done:  make(chan batchResult, 1),
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-m.closeCh:
		return nil, fmt.Errorf("store is closed")
	case m.ingestCh <- req:
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-req.done:
		return res.scanIDs, res.err
	}
}

func (m *Manager) ingestLoop() {
	defer m.wg.Done()
	const maxCoalesceItems = 500

	for {
		var first batchRequest
		select {
		case <-m.closeCh:
			// Drain any remaining queued requests before exiting
			for {
				select {
				case r := <-m.ingestCh:
					ids, err := m.persistCoalesced([]batchRequest{r})
					r.done <- batchResult{scanIDs: ids[0], err: err}
				default:
					return
				}
			}
		case first = <-m.ingestCh:
		}

		batch := []batchRequest{first}
		totalItems := len(first.items)
		for totalItems < maxCoalesceItems {
			select {
			case next := <-m.ingestCh:
				batch = append(batch, next)
				totalItems += len(next.items)
			default:
				goto flushBatch
			}
		}

	flushBatch:
		perReqIDs, err := m.persistCoalesced(batch)
		for i, req := range batch {
			var ids []int64
			if i < len(perReqIDs) {
				ids = perReqIDs[i]
			}
			req.done <- batchResult{scanIDs: ids, err: err}
		}
	}
}

func (m *Manager) persistCoalesced(reqs []batchRequest) ([][]int64, error) {
	var flat []*SubmittedItem
	for i := range reqs {
		for j := range reqs[i].items {
			flat = append(flat, &reqs[i].items[j])
		}
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)

	// Phase 1: Ensure every observation has ChainAnalyses + Milestone 4 AnalysisBundle computed
	// in parallel across CPU cores BEFORE acquiring any SQLite write transaction!
	evalWorkers := runtime.NumCPU()
	if evalWorkers < 2 {
		evalWorkers = 2
	}
	if len(flat) < evalWorkers {
		evalWorkers = len(flat)
	}
	if evalWorkers > 0 {
		idxCh := make(chan int, len(flat))
		for idx := range flat {
			idxCh <- idx
		}
		close(idxCh)
		var evalWG sync.WaitGroup
		evalWG.Add(evalWorkers)
		for w := 0; w < evalWorkers; w++ {
			go func() {
				defer evalWG.Done()
				for idx := range idxCh {
					it := flat[idx]
					if it.VantageID == "" {
						it.VantageID = "local"
					}
					if it.Port <= 0 {
						it.Port = 443
					}
					obs := it.Observation
					if obs == nil {
						continue
					}
					if obs.ScannedAt.IsZero() {
						obs.ScannedAt = time.Now().UTC()
					}
					canonicalizeObservationChains(obs)
					if len(obs.ObservedRawChains) > 0 && len(obs.ChainAnalyses) == 0 {
						evalHost := obs.Hostname
						for _, ch := range obs.ObservedRawChains {
							aiaCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
							obs.ChainAnalyses = append(obs.ChainAnalyses, m.sim.EvaluateChain(aiaCtx, ch, evalHost))
							cancel()
						}
					}
					if obs.Analysis == nil {
						obs.Analysis = analyzer.Evaluate(obs, m.refs)
					}
				}
			}()
		}
		evalWG.Wait()
	}

	// Phase 2: Persist any new certificates and verbatim raw certificate chains into `pki.db`
	if err := m.persistPKIBatch(flat, nowStr); err != nil {
		return nil, fmt.Errorf("persist pki.db: %w", err)
	}

	// Phase 3: Group items by monthly `scans_YYYY_MM.db` shard and insert scans + child rows
	byShard := make(map[string][]*indexedShardItem)
	var allIndexed []*indexedShardItem
	nowUTC := time.Now().UTC()
	for rIdx := range reqs {
		for j := range reqs[rIdx].items {
			it := &reqs[rIdx].items[j]
			ts := nowUTC
			if it.Observation != nil && !it.Observation.ScannedAt.IsZero() {
				cand := it.Observation.ScannedAt.UTC()
				// Clamp out-of-range client timestamps so rogue submissions cannot spawn thousands of shard files!
				if cand.Year() >= 2020 && !cand.After(nowUTC.Add(48*time.Hour)) {
					ts = cand
				}
			}
			key := ts.Format("2006_01")
			ii := &indexedShardItem{reqIdx: rIdx, item: it}
			byShard[key] = append(byShard[key], ii)
			allIndexed = append(allIndexed, ii)
		}
	}

	for shardKey, shardItems := range byShard {
		_, sp, err := m.GetOrCreateShardByKey(shardKey)
		if err != nil {
			return nil, fmt.Errorf("open shard %s: %w", shardKey, err)
		}
		if err := m.persistScansShardBatch(sp, shardItems, nowStr); err != nil {
			return nil, fmt.Errorf("persist scans_%s.db: %w", shardKey, err)
		}
	}

	// Phase 4: Mark leased `scan_jobs` completed/failed and bump campaign/agent counters in `state.db`
	if err := m.completeJobsBatch(flat, nowStr); err != nil {
		return nil, fmt.Errorf("update state.db jobs: %w", err)
	}

	out := make([][]int64, len(reqs))
	for _, ii := range allIndexed {
		out[ii.reqIdx] = append(out[ii.reqIdx], ii.scanID)
	}
	return out, nil
}

func (m *Manager) persistPKIBatch(items []*SubmittedItem, nowStr string) error {
	// Quick check if any observation contains a chain not yet in memory cache
	needsPKIWrite := false
	m.cacheMu.RLock()
	for _, it := range items {
		if it.Observation == nil {
			continue
		}
		for _, ch := range it.Observation.ObservedRawChains {
			if _, ok := m.chainMetaBySHA[ch.ChainSHA256]; !ok {
				needsPKIWrite = true
				break
			}
		}
		if needsPKIWrite {
			break
		}
	}
	m.cacheMu.RUnlock()

	if !needsPKIWrite {
		return nil
	}

	m.pkiWriteMu.Lock()
	defer m.pkiWriteMu.Unlock()

	tx, err := m.pkiDB.writer.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	certStmt, err := tx.Prepare(`
		INSERT INTO certificates (
			sha256, sha1, spki_sha256, subject_spki_sha256, pin_sha256, serial_hex, version,
			is_ca, is_self_signed, cert_type, parse_error,
			subject_cn, subject_org, subject_dn, issuer_cn, issuer_org, issuer_dn,
			not_before, not_after, validity_days,
			key_alg, key_bits, curve_or_param, is_pqc_key, sig_alg, is_pqc_sig,
			validation_type, must_staple, sct_embedded_count, zlint_errors_count, zlint_warnings_count,
			first_seen, last_seen, parsed_json, raw_der
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(sha256) DO UPDATE SET last_seen = excluded.last_seen
	`)
	if err != nil {
		return err
	}
	defer certStmt.Close()

	sanStmt, err := tx.Prepare(`INSERT OR IGNORE INTO cert_sans(cert_id, san_type, san_value, reversed_dns) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer sanStmt.Close()

	edgeStmt, err := tx.Prepare(`INSERT OR IGNORE INTO cert_edges(child_cert_id, parent_cert_id, signature_valid) VALUES (?, ?, 1)`)
	if err != nil {
		return err
	}
	defer edgeStmt.Close()

	sctStmt, err := tx.Prepare(`
		INSERT OR IGNORE INTO cert_scts(cert_id, source, log_id_hex, log_description, log_operator, sct_timestamp, sig_valid, log_status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer sctStmt.Close()

	chainStmt, err := tx.Prepare(`
		INSERT INTO certificate_chains (
			chain_sha256, cert_count, leaf_cert_id, cert_ids_json, wire_anomalies_json,
			raw_chain_pem, raw_wire_cert_msg, first_seen, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(chain_sha256) DO UPDATE SET last_seen = excluded.last_seen
	`)
	if err != nil {
		return err
	}
	defer chainStmt.Close()

	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()

	for _, it := range items {
		obs := it.Observation
		if obs == nil {
			continue
		}
		analysisBySHA := make(map[string]*model.ChainAnalysis, len(obs.ChainAnalyses))
		for i := range obs.ChainAnalyses {
			ca := &obs.ChainAnalyses[i]
			analysisBySHA[ca.ChainSHA256] = ca
		}

		for _, rawCh := range obs.ObservedRawChains {
			if !model.IsValidSHA256Hex(rawCh.ChainSHA256) {
				continue
			}
			if _, exists := m.chainMetaBySHA[rawCh.ChainSHA256]; exists {
				continue
			}

			// Reconstruct DER slice from RawChainPEM if CertsDER was omitted in wire serialization
			certsDER := rawCh.CertsDER
			if len(certsDER) == 0 && rawCh.RawChainPEM != "" {
				certsDER = decodePEMCerts([]byte(rawCh.RawChainPEM))
			}

			ca := analysisBySHA[rawCh.ChainSHA256]
			var certIDs []int64
			var leafCertID int64
			var leafSHA string

			for idx, der := range certsDER {
				sum := sha256.Sum256(der)
				cSHA := hex.EncodeToString(sum[:])
				if idx == 0 {
					leafSHA = cSHA
				}
				if cid, ok := m.certIDBySHA[cSHA]; ok {
					certIDs = append(certIDs, cid)
					if idx == 0 {
						leafCertID = cid
					}
					continue
				}

				var pc model.ParsedCertificate
				if ca != nil && idx < len(ca.Certificates) {
					pc = ca.Certificates[idx]
				} else {
					pc = minimalParsedCertFromDER(idx, cSHA, der)
				}

				parsedJSONBytes, _ := json.Marshal(pc)
				zErrs, zWarns := 0, 0
				if pc.ZLint != nil {
					zErrs = pc.ZLint.ErrorsCount + pc.ZLint.FatalsCount
					zWarns = pc.ZLint.WarningsCount
				}
				certType := pc.CertType
				if certType == "" {
					certType = "x509"
				}
				parseErr := strings.Join(pc.ParseWarnings, "; ")

				res, err := certStmt.Exec(
					cSHA, pc.SHA1Fingerprint, pc.SPKISHA256, pc.SubjectSPKISHA256, pc.PinSHA256, pc.SerialHex, pc.Version,
					boolInt(pc.IsCA), boolInt(pc.IsSelfSigned), certType, parseErr,
					pc.SubjectCN, strings.Join(pc.SubjectOrg, ", "), pc.SubjectDN,
					pc.IssuerCN, strings.Join(pc.IssuerOrg, ", "), pc.IssuerDN,
					formatOptTime(pc.NotBefore), formatOptTime(pc.NotAfter), pc.ValidityDays,
					pc.KeyAlgorithm, pc.KeyBits, pc.CurveOrParam, boolInt(pc.IsPQCKey),
					pc.SignatureAlgorithm, boolInt(pc.IsPQCSignature),
					pc.ValidationType, boolInt(pc.MustStaple), len(pc.EmbeddedSCTs), zErrs, zWarns,
					nowStr, nowStr, string(parsedJSONBytes), der,
				)
				if err != nil {
					return err
				}
				cid, err := res.LastInsertId()
				if err != nil || cid == 0 {
					_ = tx.QueryRow(`SELECT id FROM certificates WHERE sha256 = ?`, cSHA).Scan(&cid)
				}
				m.certIDBySHA[cSHA] = cid
				certIDs = append(certIDs, cid)
				if idx == 0 {
					leafCertID = cid
				}

				for _, dnsName := range pc.SANDNSNames {
					if _, err := sanStmt.Exec(cid, "dns", strings.ToLower(dnsName), ReverseDNS(dnsName)); err != nil {
						return err
					}
				}
				for _, ipSan := range pc.SANIPAddresses {
					if _, err := sanStmt.Exec(cid, "ip", ipSan, ipSan); err != nil {
						return err
					}
				}
				for _, sct := range pc.EmbeddedSCTs {
					if _, err := sctStmt.Exec(
						cid, sct.Source, sct.LogIDHex, sct.LogDescription, sct.LogOperator,
						formatOptTime(sct.Timestamp), boolInt(sct.SignatureValid), sct.LogStatus,
					); err != nil {
						return err
					}
				}
			}

			// Record adjacent wire parent-child edges in `cert_edges`
			for i := 0; i+1 < len(certIDs); i++ {
				if certIDs[i] != certIDs[i+1] {
					_, _ = edgeStmt.Exec(certIDs[i], certIDs[i+1])
				}
			}

			// Ensure RawChainPEM is always populated verbatim
			rawPEM := rawCh.RawChainPEM
			if rawPEM == "" && len(certsDER) > 0 {
				var sb strings.Builder
				for _, der := range certsDER {
					_ = pem.Encode(&sb, &pem.Block{Type: "CERTIFICATE", Bytes: der})
				}
				rawPEM = sb.String()
			}

			certIDsJSON, _ := json.Marshal(certIDs)
			var anomalies []string
			if ca != nil {
				anomalies = ca.WireOrderAnomalies
			}
			anomJSON, _ := json.Marshal(anomalies)

			var leafNullable any
			if leafCertID > 0 {
				leafNullable = leafCertID
			}

			cRes, err := chainStmt.Exec(
				rawCh.ChainSHA256, len(certsDER), leafNullable, string(certIDsJSON), string(anomJSON),
				rawPEM, rawCh.RawWireCertMsg, nowStr, nowStr,
			)
			if err != nil {
				return err
			}
			chainID, err := cRes.LastInsertId()
			if err != nil || chainID == 0 {
				_ = tx.QueryRow(`SELECT id FROM certificate_chains WHERE chain_sha256 = ?`, rawCh.ChainSHA256).Scan(&chainID)
			}

			m.chainMetaBySHA[rawCh.ChainSHA256] = cachedChainMeta{
				id:         chainID,
				leafCertID: leafCertID,
				leafSHA256: leafSHA,
				certIDs:    certIDs,
			}

			// Optional content-addressed mirror on disk (`<MirrorChainsDir>/<ab>/<cd>/<sha256>.pem`)
			if m.opts.MirrorChainsDir != "" && model.IsValidSHA256Hex(rawCh.ChainSHA256) {
				subDir := filepath.Join(m.opts.MirrorChainsDir, rawCh.ChainSHA256[:2], rawCh.ChainSHA256[2:4])
				if mkErr := os.MkdirAll(subDir, 0700); mkErr == nil {
					_ = os.WriteFile(filepath.Join(subDir, rawCh.ChainSHA256+".pem"), []byte(rawPEM), 0600)
					if len(rawCh.RawWireCertMsg) > 0 {
						_ = os.WriteFile(filepath.Join(subDir, rawCh.ChainSHA256+".wire.bin"), rawCh.RawWireCertMsg, 0600)
					}
				}
			}
		}
	}

	return tx.Commit()
}

func decodePEMCerts(raw []byte) [][]byte {
	const maxChainCerts = 32
	var out [][]byte
	rest := raw
	for len(out) < maxChainCerts {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			out = append(out, blk.Bytes)
		}
	}
	return out
}

// canonicalizeObservationChains recomputes every submitted chain's SHA-256 digest from its actual
// certificate/wire bytes and caps chain length to 32 certificates, preventing cache poisoning and path traversal.
func canonicalizeObservationChains(obs *model.RawScanObservation) {
	if obs == nil || len(obs.ObservedRawChains) == 0 {
		return
	}
	remap := make(map[string]string)
	kept := make([]model.RawCertChain, 0, len(obs.ObservedRawChains))
	for _, ch := range obs.ObservedRawChains {
		ders := ch.CertsDER
		if len(ders) == 0 && ch.RawChainPEM != "" {
			ders = decodePEMCerts([]byte(ch.RawChainPEM))
		}
		if len(ders) > 32 {
			ders = ders[:32]
			ch.CertsDER = ders
		}
		if len(ders) == 0 && len(ch.RawWireCertMsg) == 0 {
			continue
		}
		actualSHA := model.ComputeChainSHA256(ders, ch.RawWireCertMsg)
		if ch.ChainSHA256 != "" && ch.ChainSHA256 != actualSHA {
			remap[ch.ChainSHA256] = actualSHA
		}
		ch.ChainSHA256 = actualSHA
		kept = append(kept, ch)
	}
	obs.ObservedRawChains = kept
	if len(remap) > 0 {
		for i := range obs.ChainAnalyses {
			if newSHA, ok := remap[obs.ChainAnalyses[i].ChainSHA256]; ok {
				obs.ChainAnalyses[i].ChainSHA256 = newSHA
			}
		}
		for i := range obs.Endpoints {
			for j := range obs.Endpoints[i].PersonaHandshakes {
				if newSHA, ok := remap[obs.Endpoints[i].PersonaHandshakes[j].ChainSHA256]; ok {
					obs.Endpoints[i].PersonaHandshakes[j].ChainSHA256 = newSHA
				}
			}
			if obs.Endpoints[i].QUIC != nil {
				if newSHA, ok := remap[obs.Endpoints[i].QUIC.ChainSHA256]; ok {
					obs.Endpoints[i].QUIC.ChainSHA256 = newSHA
				}
			}
		}
	}
}

func minimalParsedCertFromDER(pos int, shaHex string, der []byte) model.ParsedCertificate {
	return model.ParsedCertificate{
		PositionInChain:   pos,
		CertType:          "x509",
		SHA256Fingerprint: shaHex,
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func formatOptTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func hasProto(vers []model.ProtocolVersion, target model.ProtocolVersion) int {
	return boolInt(slices.Contains(vers, target))
}
