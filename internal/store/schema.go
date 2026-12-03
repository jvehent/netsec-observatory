package store

const stateDBSchema = `
CREATE TABLE IF NOT EXISTS agents (
	agent_id         TEXT PRIMARY KEY,
	hostname         TEXT NOT NULL DEFAULT '',
	tailscale_ip     TEXT NOT NULL DEFAULT '',
	vantage_label    TEXT NOT NULL DEFAULT '',
	geo_country      TEXT NOT NULL DEFAULT '',
	asn              INTEGER NOT NULL DEFAULT 0,
	version          TEXT NOT NULL DEFAULT '',
	workers          INTEGER NOT NULL DEFAULT 0,
	completed_jobs   INTEGER NOT NULL DEFAULT 0,
	failed_jobs      INTEGER NOT NULL DEFAULT 0,
	last_heartbeat   TEXT NOT NULL,
	registered_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS campaigns (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	name             TEXT NOT NULL,
	mode             TEXT NOT NULL DEFAULT 'any-vantage',
	scan_profile     TEXT NOT NULL DEFAULT 'standard',
	status           TEXT NOT NULL DEFAULT 'running',
	total_targets    INTEGER NOT NULL DEFAULT 0,
	completed_count  INTEGER NOT NULL DEFAULT 0,
	failed_count     INTEGER NOT NULL DEFAULT 0,
	created_at       TEXT NOT NULL,
	updated_at       TEXT NOT NULL,
	notes            TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS scan_jobs (
	id                 INTEGER PRIMARY KEY AUTOINCREMENT,
	campaign_id        INTEGER NOT NULL REFERENCES campaigns(id),
	target_domain      TEXT NOT NULL,
	target_port        INTEGER NOT NULL DEFAULT 443,
	tranco_rank        INTEGER NOT NULL DEFAULT 0,
	vantage_filter     TEXT NOT NULL DEFAULT '',
	status             TEXT NOT NULL DEFAULT 'pending',
	leased_by          TEXT NOT NULL DEFAULT '',
	lease_expires_unix INTEGER NOT NULL DEFAULT 0,
	attempts           INTEGER NOT NULL DEFAULT 0,
	last_error         TEXT NOT NULL DEFAULT '',
	completed_at       TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_scan_jobs_lease ON scan_jobs(campaign_id, status, id);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_status_id ON scan_jobs(status, id);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_expiry ON scan_jobs(status, lease_expires_unix);

CREATE TABLE IF NOT EXISTS do_not_scan (
	pattern   TEXT PRIMARY KEY,
	kind      TEXT NOT NULL,
	reason    TEXT NOT NULL DEFAULT '',
	added_at  TEXT NOT NULL
);
`

const pkiDBSchema = `
CREATE TABLE IF NOT EXISTS certificates (
	id                    INTEGER PRIMARY KEY AUTOINCREMENT,
	sha256                TEXT NOT NULL UNIQUE,
	sha1                  TEXT NOT NULL DEFAULT '',
	spki_sha256           TEXT NOT NULL DEFAULT '',
	subject_spki_sha256   TEXT NOT NULL DEFAULT '',
	pin_sha256            TEXT NOT NULL DEFAULT '',
	serial_hex            TEXT NOT NULL DEFAULT '',
	version               INTEGER NOT NULL DEFAULT 0,
	is_ca                 INTEGER NOT NULL DEFAULT 0,
	is_self_signed        INTEGER NOT NULL DEFAULT 0,
	cert_type             TEXT NOT NULL DEFAULT 'x509',
	parse_error           TEXT NOT NULL DEFAULT '',
	subject_cn            TEXT NOT NULL DEFAULT '',
	subject_org           TEXT NOT NULL DEFAULT '',
	subject_dn            TEXT NOT NULL DEFAULT '',
	issuer_cn             TEXT NOT NULL DEFAULT '',
	issuer_org            TEXT NOT NULL DEFAULT '',
	issuer_dn             TEXT NOT NULL DEFAULT '',
	not_before            TEXT NOT NULL DEFAULT '',
	not_after             TEXT NOT NULL DEFAULT '',
	validity_days         INTEGER NOT NULL DEFAULT 0,
	key_alg               TEXT NOT NULL DEFAULT '',
	key_bits              INTEGER NOT NULL DEFAULT 0,
	curve_or_param        TEXT NOT NULL DEFAULT '',
	is_pqc_key            INTEGER NOT NULL DEFAULT 0,
	sig_alg               TEXT NOT NULL DEFAULT '',
	is_pqc_sig            INTEGER NOT NULL DEFAULT 0,
	validation_type       TEXT NOT NULL DEFAULT '',
	must_staple           INTEGER NOT NULL DEFAULT 0,
	sct_embedded_count    INTEGER NOT NULL DEFAULT 0,
	zlint_errors_count    INTEGER NOT NULL DEFAULT 0,
	zlint_warnings_count  INTEGER NOT NULL DEFAULT 0,
	first_seen            TEXT NOT NULL,
	last_seen             TEXT NOT NULL,
	parsed_json           TEXT NOT NULL DEFAULT '',
	raw_der               BLOB NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_certs_spki ON certificates(spki_sha256);
CREATE INDEX IF NOT EXISTS idx_certs_subj_spki ON certificates(subject_spki_sha256);
CREATE INDEX IF NOT EXISTS idx_certs_issuer_cn ON certificates(issuer_cn);
CREATE INDEX IF NOT EXISTS idx_certs_issuer_org ON certificates(issuer_org);
CREATE INDEX IF NOT EXISTS idx_certs_key_alg ON certificates(key_alg);
CREATE INDEX IF NOT EXISTS idx_certs_validity ON certificates(validity_days);

CREATE TABLE IF NOT EXISTS certificate_chains (
	id                   INTEGER PRIMARY KEY AUTOINCREMENT,
	chain_sha256         TEXT NOT NULL UNIQUE,
	cert_count           INTEGER NOT NULL,
	leaf_cert_id         INTEGER REFERENCES certificates(id),
	cert_ids_json        TEXT NOT NULL,
	wire_anomalies_json  TEXT NOT NULL DEFAULT '[]',
	raw_chain_pem        TEXT NOT NULL,
	raw_wire_cert_msg    BLOB,
	first_seen           TEXT NOT NULL,
	last_seen            TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_chains_leaf ON certificate_chains(leaf_cert_id);

CREATE TABLE IF NOT EXISTS cert_sans (
	cert_id       INTEGER NOT NULL REFERENCES certificates(id),
	san_type      TEXT NOT NULL,
	san_value     TEXT NOT NULL,
	reversed_dns  TEXT NOT NULL,
	UNIQUE(cert_id, san_type, san_value)
);

CREATE INDEX IF NOT EXISTS idx_cert_sans_rev ON cert_sans(reversed_dns);

CREATE TABLE IF NOT EXISTS cert_edges (
	child_cert_id    INTEGER NOT NULL REFERENCES certificates(id),
	parent_cert_id   INTEGER NOT NULL REFERENCES certificates(id),
	signature_valid  INTEGER NOT NULL DEFAULT 1,
	PRIMARY KEY(child_cert_id, parent_cert_id)
);

CREATE INDEX IF NOT EXISTS idx_cert_edges_parent ON cert_edges(parent_cert_id);

CREATE TABLE IF NOT EXISTS cert_scts (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	cert_id          INTEGER NOT NULL REFERENCES certificates(id),
	source           TEXT NOT NULL,
	log_id_hex       TEXT NOT NULL,
	log_description  TEXT NOT NULL DEFAULT '',
	log_operator     TEXT NOT NULL DEFAULT '',
	sct_timestamp    TEXT NOT NULL DEFAULT '',
	sig_valid        INTEGER NOT NULL DEFAULT 0,
	log_status       TEXT NOT NULL DEFAULT '',
	UNIQUE(cert_id, source, log_id_hex, sct_timestamp)
);

CREATE INDEX IF NOT EXISTS idx_cert_scts_operator ON cert_scts(log_operator);

CREATE TABLE IF NOT EXISTS root_store_entries (
	store           TEXT NOT NULL,
	sha256          TEXT NOT NULL,
	subject_dn      TEXT NOT NULL,
	distrust_after  TEXT NOT NULL DEFAULT '',
	PRIMARY KEY(store, sha256)
);

CREATE TABLE IF NOT EXISTS ct_logs (
	log_id_hex   TEXT PRIMARY KEY,
	description  TEXT NOT NULL,
	operator     TEXT NOT NULL,
	state        TEXT NOT NULL,
	is_tiled     INTEGER NOT NULL DEFAULT 0
);
`

const scansShardSchema = `
CREATE TABLE IF NOT EXISTS scans (
	id                        INTEGER PRIMARY KEY AUTOINCREMENT,
	scanned_at                TEXT NOT NULL,
	campaign_id               INTEGER NOT NULL DEFAULT 0,
	job_id                    INTEGER NOT NULL DEFAULT 0,
	vantage_id                TEXT NOT NULL DEFAULT 'local',
	target_domain             TEXT NOT NULL,
	target_port               INTEGER NOT NULL DEFAULT 443,
	ip_addr                   TEXT NOT NULL DEFAULT '',
	ip_version                INTEGER NOT NULL DEFAULT 0,
	target_asn                INTEGER NOT NULL DEFAULT 0,
	tranco_rank               INTEGER NOT NULL DEFAULT 0,
	duration_ms               INTEGER NOT NULL DEFAULT 0,
	scan_error                TEXT NOT NULL DEFAULT '',
	has_tls                   INTEGER NOT NULL DEFAULT 0,
	sslv2                     INTEGER NOT NULL DEFAULT 0,
	sslv3                     INTEGER NOT NULL DEFAULT 0,
	tls10                     INTEGER NOT NULL DEFAULT 0,
	tls11                     INTEGER NOT NULL DEFAULT 0,
	tls12                     INTEGER NOT NULL DEFAULT 0,
	tls13                     INTEGER NOT NULL DEFAULT 0,
	quic_h3                   INTEGER NOT NULL DEFAULT 0,
	pqc_kex_status            TEXT NOT NULL DEFAULT '',
	pqc_auth_status           TEXT NOT NULL DEFAULT '',
	pqc_ready                 INTEGER NOT NULL DEFAULT 0,
	pp_26_4956                INTEGER NOT NULL DEFAULT 0,
	cnsa2                     INTEGER NOT NULL DEFAULT 0,
	pqc_middlebox_intolerant  INTEGER NOT NULL DEFAULT 0,
	preferred_version         TEXT NOT NULL DEFAULT '',
	preferred_cipher          TEXT NOT NULL DEFAULT '',
	preferred_group           TEXT NOT NULL DEFAULT '',
	server_cipher_order       TEXT NOT NULL DEFAULT '',
	primary_chain_id          INTEGER NOT NULL DEFAULT 0,
	primary_chain_sha256      TEXT NOT NULL DEFAULT '',
	primary_cert_id           INTEGER NOT NULL DEFAULT 0,
	primary_cert_sha256       TEXT NOT NULL DEFAULT '',
	chrome_trusted            INTEGER NOT NULL DEFAULT 0,
	chrome_verdict            TEXT NOT NULL DEFAULT '',
	firefox_trusted           INTEGER NOT NULL DEFAULT 0,
	firefox_verdict           TEXT NOT NULL DEFAULT '',
	trust_divergence          INTEGER NOT NULL DEFAULT 0,
	sc081_compliant           INTEGER NOT NULL DEFAULT 1,
	ocsp_stapled              INTEGER NOT NULL DEFAULT 0,
	sct_valid_count           INTEGER NOT NULL DEFAULT 0,
	sct_operator_count        INTEGER NOT NULL DEFAULT 0,
	hsts_status               TEXT NOT NULL DEFAULT '',
	hsts_max_age              INTEGER NOT NULL DEFAULT 0,
	hsts_preload_eligible     INTEGER NOT NULL DEFAULT 0,
	redirects_https           INTEGER NOT NULL DEFAULT 0,
	caa_present               INTEGER NOT NULL DEFAULT 0,
	ech_advertised            INTEGER NOT NULL DEFAULT 0,
	ech_accepted              INTEGER NOT NULL DEFAULT 0,
	server_header             TEXT NOT NULL DEFAULT '',
	mozilla_level             TEXT NOT NULL DEFAULT '',
	grade                     TEXT NOT NULL DEFAULT '',
	analyzer_versions_json    TEXT NOT NULL DEFAULT '',
	raw_observation_zstd      BLOB
);

CREATE INDEX IF NOT EXISTS idx_scans_campaign ON scans(campaign_id);
CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(target_domain);
CREATE INDEX IF NOT EXISTS idx_scans_rank ON scans(tranco_rank);
CREATE INDEX IF NOT EXISTS idx_scans_has_tls ON scans(has_tls);
CREATE INDEX IF NOT EXISTS idx_scans_pqc ON scans(pqc_kex_status);
CREATE INDEX IF NOT EXISTS idx_scans_chrome ON scans(chrome_verdict);
CREATE INDEX IF NOT EXISTS idx_scans_firefox ON scans(firefox_verdict);
CREATE INDEX IF NOT EXISTS idx_scans_mozilla ON scans(mozilla_level);
CREATE INDEX IF NOT EXISTS idx_scans_grade ON scans(grade);
CREATE INDEX IF NOT EXISTS idx_scans_chain ON scans(primary_chain_id);
CREATE INDEX IF NOT EXISTS idx_scans_cert ON scans(primary_cert_id);

CREATE TABLE IF NOT EXISTS scan_ciphers (
	scan_id        INTEGER NOT NULL REFERENCES scans(id),
	priority       INTEGER NOT NULL,
	protocol_mask  TEXT NOT NULL,
	iana_id        INTEGER NOT NULL,
	cipher_name    TEXT NOT NULL,
	kex_type       TEXT NOT NULL DEFAULT '',
	enc_alg        TEXT NOT NULL DEFAULT '',
	enc_bits       INTEGER NOT NULL DEFAULT 0,
	pfs            INTEGER NOT NULL DEFAULT 0,
	group_or_dh    TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_scan_ciphers_scan ON scan_ciphers(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_ciphers_name ON scan_ciphers(cipher_name);

CREATE TABLE IF NOT EXISTS scan_groups (
	scan_id       INTEGER NOT NULL REFERENCES scans(id),
	priority      INTEGER NOT NULL,
	group_id      INTEGER NOT NULL,
	group_name    TEXT NOT NULL,
	category      TEXT NOT NULL DEFAULT '',
	is_pqc        INTEGER NOT NULL DEFAULT 0,
	is_hybrid     INTEGER NOT NULL DEFAULT 0,
	hrr_required  INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_scan_groups_scan ON scan_groups(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_groups_name ON scan_groups(group_name);

CREATE TABLE IF NOT EXISTS scan_chains (
	scan_id                  INTEGER NOT NULL REFERENCES scans(id),
	transport                TEXT NOT NULL,
	persona                  TEXT NOT NULL,
	chain_id                 INTEGER NOT NULL,
	chain_sha256             TEXT NOT NULL,
	leaf_cert_id             INTEGER NOT NULL DEFAULT 0,
	raw_ocsp_staple          BLOB,
	raw_sct_tls_ext          BLOB,
	chrome_verdict           TEXT NOT NULL DEFAULT '',
	firefox_verdict          TEXT NOT NULL DEFAULT '',
	validation_details_json  TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_scan_chains_scan ON scan_chains(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_chains_sha ON scan_chains(chain_sha256);

CREATE TABLE IF NOT EXISTS scan_findings (
	scan_id   INTEGER NOT NULL REFERENCES scans(id),
	analyzer  TEXT NOT NULL,
	severity  TEXT NOT NULL,
	code      TEXT NOT NULL,
	summary   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_findings_scan ON scan_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_code ON scan_findings(code);
`
