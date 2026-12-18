package main

// sqlite.go — SQLite storage backend for bucket snapshots.
//
// Replaces buckets.v2.csv for historical queries. The CSV file is still
// written for backward compatibility during the transition period, but
// renderToDisk and readCSVTail prefer SQLite when available.
//
// Migration: on first startup, if buckets.db doesn't exist but buckets.v2.csv
// does, the CSV is imported into SQLite. This preserves all history.
//
// Schema:
//   CREATE TABLE buckets (
//     ts INTEGER NOT NULL,           -- collected timestamp (unix seconds)
//     bucket_id TEXT NOT NULL,       -- labeled bucket addr
//     instances INTEGER,
//     min_rtt REAL,
//     ref_rate REAL,                 -- Mbps
//     best_i INTEGER,
//     best_alg TEXT,
//     rate_best_i INTEGER,
//     rate_best_v REAL,
//     mv TEXT,                       -- JSON array of 16 metric_value floats
//     re TEXT,                       -- JSON array of 16 rate_ema floats
//     ss TEXT,                       -- JSON array of 16 swap_score ints
//     bs TEXT,                       -- JSON array of 16 bad_streak ints
//     ns TEXT,                       -- JSON array of 16 null_streak ints
//     tcp_rmem_min INTEGER,
//     tcp_rmem_def INTEGER,
//     tcp_rmem_max INTEGER
//   );
//   CREATE INDEX idx_buckets_ts_bucket ON buckets(ts, bucket_id);
//   CREATE INDEX idx_buckets_bucket ON buckets(bucket_id);
//
// v0.9.108-lean: dedup now runs BEFORE serialization.  v0.9.104 built the
// five JSON arrays and hashed them for every host on every write cycle,
// THEN checked whether the data had changed — so the common (unchanged)
// case still paid 5x json.Marshal + hashing per host per cycle.  Now a
// cheap pre-check hash over the raw field values (same equivalence class
// as the JSON hash — it covers exactly the values that get serialized)
// short-circuits the whole serialization path when nothing changed.
// When a write IS needed, the original v0.9.104 hash is computed and
// stored in lastWriteHash with identical semantics and values.

import (
        "bufio"
        "database/sql"
        "encoding/json"
        "fmt"
        "hash/fnv"
        "os"
        "path/filepath"
        "runtime/debug"
        "strconv"
        "strings"
        "sync"
        "time"

        _ "modernc.org/sqlite"
)

var (
	sqliteDB     *sql.DB
	sqliteOnce   sync.Once
	sqliteMu     sync.Mutex
	sqliteInitMu sync.Mutex // guards initSQLite race window

	// v0.9.104: dedup state — skip INSERT when per-host snapshot unchanged.
	// Keyed by host addr. Value is the FNV-1a 64-bit hash of the
	// non-timestamp fields. Reset to empty on startup (cold cache = full
	// write on first cycle, then incremental after).
	lastWriteHash   map[string]uint64
	lastWriteHashMu sync.Mutex

	// v0.9.108: pre-check hash over the raw (pre-serialization) values.
	// Keyed by host addr; stored only after a successful INSERT (or when
	// the original hash proves the row is already in the DB).  Equivalent
	// to lastWriteHash up to hash collision: it covers exactly the values
	// that are serialized into the row.
	lastPreHash map[string]uint64

	// sqliteMaxBytes — hard cap before aggressive prune.
	// 50 MB chosen because (a) modernc.org/sqlite baseline allocator
	// overhead is ~3-5 MB, (b) typical 7-day bucket churn is <30 MB,
	// (c) low-RAM hosts (al: 967 MB) cannot afford 200+ MB DB.
	sqliteMaxBytes int64 = 50 * 1024 * 1024

	// v0.9.104 H6: throttle writeBucketSQLite to 60s (was 30s).
	// Combined with the dedup hash, this cuts SQL round-trips by
	// ~75% on stable hosts.
	//
	// v0.9.131 FIX: this used to be a per-CALL parity counter
	// (sqliteWriteCycle++ on every writeBucketSQLite invocation).
	// writeBucketSQLite is called once per HOST per cycle, so the
	// counter advanced once per host, not once per cycle: with an
	// EVEN number of hosts (e.g. 324 on the main host), the hosts
	// at odd call positions were skipped on EVERY cycle — permanent
	// silent data loss for ~half the buckets. The throttle is now
	// time-based: a write pass is allowed only if ≥45s have passed
	// since the last one, so every 30s cycle writes the whole fleet
	// every other cycle (60s resolution), independent of host
	// count, host order, and cycle timing jitter.
	sqliteLastWriteAt int64 // unix seconds of the last allowed write pass
	sqliteWriteMu     sync.Mutex
)

// sqlitePath returns the path to the SQLite database file.
func sqlitePath() string {
	return filepath.Join(histDir, "buckets.db")
}

// initSQLite opens (or creates) the SQLite database and creates tables.
// Called once at startup via sync.Once.
func initSQLite() {
	sqliteOnce.Do(func() {
		// v0.9.104: initialize dedup map
		lastWriteHash = make(map[string]uint64, 64)
		// v0.9.108: initialize pre-check dedup map
		lastPreHash = make(map[string]uint64, 64)

		dbPath := sqlitePath()
		// Ensure parent directory exists
		os.MkdirAll(filepath.Dir(dbPath), 0755)

		// v0.9.104: DSN with _pragma query params — applied on every
		// connection so they survive pool recycling.
		//   journal_mode=WAL         — concurrent readers + 1 writer
		//   synchronous=NORMAL       — fsync only on commit
		//   busy_timeout=5000        — 5s retry on lock contention
		//   mmap_size=8388608        — 8MB mmap ceiling (default
		//                              unlimited reserves huge VA space
		//                              and trips VPS OOM-killer heuristics)
		//   cache_size=-512          — 512KB page cache (was -8000 = 8MB)
		//   temp_store=MEMORY        — no temp files on disk
		//   soft_heap_limit=20971520 — 20MB hard ceiling on SQLite\'s
		//                              internal allocator (modernc.org/sqlite
		//                              passes this through to its malloc wrapper)
		dsn := dbPath +
			"?_pragma=journal_mode(WAL)" +
			"&_pragma=synchronous(NORMAL)" +
			"&_pragma=busy_timeout(5000)" +
			"&_pragma=mmap_size(8388608)" +
			"&_pragma=cache_size(-512)" +
			"&_pragma=temp_store(MEMORY)" +
			"&_pragma=soft_heap_limit(20971520)"

		db, err := sql.Open("sqlite", dsn)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sqlite: open failed: %v\n", err)
			return
		}
		// Optimize for write throughput + low RSS
		db.SetMaxOpenConns(1) // SQLite single-writer
		// Belt-and-suspenders: re-apply critical PRAGMAs via Exec too
		// (some modernc.org/sqlite versions only honor _pragma on the
		// initial connection, not pool-reclaimed ones).
		db.Exec("PRAGMA synchronous=NORMAL")
		db.Exec("PRAGMA cache_size=-512")   // 512KB (was 8MB)
		db.Exec("PRAGMA mmap_size=8388608") // 8MB mmap ceiling
		db.Exec("PRAGMA temp_store=MEMORY")
		db.Exec("PRAGMA soft_heap_limit=20971520") // 20MB
		db.Exec("PRAGMA wal_autocheckpoint=200")   // ~800KB

		// v0.9.104: cap Go heap pressure so SQLite allocations don\'t
		// trigger stop-the-world GC. Defensive in case main.go ordering
		// changes; main.go already sets GOMEMLIMIT=200MiB + GOGC=30.
		debug.SetGCPercent(watchdogGOGC)

		_, err = db.Exec(`CREATE TABLE IF NOT EXISTS buckets (
			ts INTEGER NOT NULL,
			bucket_id TEXT NOT NULL,
			instances INTEGER,
			min_rtt REAL,
			ref_rate REAL,
			best_i INTEGER,
			best_alg TEXT,
			rate_best_i INTEGER,
			rate_best_v REAL,
			mv TEXT,
			re TEXT,
			ss TEXT,
			bs TEXT,
			ns TEXT,
			tcp_rmem_min INTEGER,
			tcp_rmem_def INTEGER,
			tcp_rmem_max INTEGER
		)`)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sqlite: create table failed: %v\n", err)
			return
		}

		db.Exec("CREATE INDEX IF NOT EXISTS idx_buckets_ts_bucket ON buckets(ts, bucket_id)")
		db.Exec("CREATE INDEX IF NOT EXISTS idx_buckets_bucket ON buckets(bucket_id)")

		sqliteDB = db

		// Check if we need to migrate from CSV
		var count int
		err = db.QueryRow("SELECT COUNT(*) FROM buckets").Scan(&count)
		if err == nil && count == 0 {
			csvPath := bucketsCSVPath
			if _, err := os.Stat(csvPath); err == nil {
				fmt.Fprintf(os.Stderr, "sqlite: migrating %s to %s...\n", csvPath, dbPath)
				migrateCSVToSQLite(csvPath)
			}
		}
	})
}

// migrateCSVToSQLite reads a buckets CSV file and imports all rows into
// the SQLite database. Called once on first startup when the DB is empty.
func migrateCSVToSQLite(csvPath string) {
	f, err := os.Open(csvPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sqlite: migration: cannot open CSV: %v\n", err)
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1<<20), 8<<20) // 8MB max line

	// Read header to determine column layout
	if !scanner.Scan() {
		fmt.Fprintf(os.Stderr, "sqlite: migration: empty CSV\n")
		return
	}
	header := strings.Split(scanner.Text(), ",")

	// Build column index map
	colIdx := make(map[string]int)
	for i, col := range header {
		colIdx[col] = i
	}

	tx, err := sqliteDB.Begin()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sqlite: migration: begin tx failed: %v\n", err)
		return
	}
	stmt, err := tx.Prepare(`INSERT INTO buckets
		(ts, bucket_id, instances, min_rtt, ref_rate, best_i, best_alg,
		 rate_best_i, rate_best_v, mv, re, ss, bs, ns,
		 tcp_rmem_min, tcp_rmem_def, tcp_rmem_max)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sqlite: migration: prepare failed: %v\n", err)
		tx.Rollback()
		return
	}
	defer stmt.Close()

	rowCount := 0
	batchStart := time.Now()

	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ",")
		if len(fields) < len(header) {
			continue
		}

		// Extract core fields
		tsStr := getField(fields, colIdx, "collected_ts")
		ts, _ := strconv.ParseInt(tsStr, 10, 64)
		if ts == 0 {
			continue
		}
		bucketID := getField(fields, colIdx, "addr")
		if bucketID == "" {
			continue
		}
		instances, _ := strconv.Atoi(getField(fields, colIdx, "instances"))
		minRtt, _ := strconv.ParseFloat(getField(fields, colIdx, "min_rtt"), 64)
		refRate, _ := strconv.ParseFloat(getField(fields, colIdx, "ref_rate"), 64)
		bestI, _ := strconv.Atoi(getField(fields, colIdx, "best_i"))
		bestAlg := getField(fields, colIdx, "best_alg")
		rateBestI, _ := strconv.Atoi(getField(fields, colIdx, "rate_best_i"))
		rateBestV, _ := strconv.ParseFloat(getField(fields, colIdx, "rate_best_v"), 64)
		rmemMin, _ := strconv.Atoi(getField(fields, colIdx, "tcp_rmem_min"))
		rmemDef, _ := strconv.Atoi(getField(fields, colIdx, "tcp_rmem_def"))
		rmemMax, _ := strconv.Atoi(getField(fields, colIdx, "tcp_rmem_max"))

		// Build JSON arrays for per-algorithm metrics
		mv := extractAlgArray(fields, colIdx, "mv_")
		re := extractAlgArray(fields, colIdx, "re_")
		ss := extractAlgArray(fields, colIdx, "ss_")
		bs := extractAlgArray(fields, colIdx, "bs_")
		ns := extractAlgArray(fields, colIdx, "ns_")

		_, err := stmt.Exec(ts, bucketID, instances, minRtt, refRate, bestI, bestAlg,
			rateBestI, rateBestV, mv, re, ss, bs, ns,
			rmemMin, rmemDef, rmemMax)
		if err != nil {
			// Log but continue — a few bad rows shouldn't abort the migration
			fmt.Fprintf(os.Stderr, "sqlite: migration: row %d failed: %v\n", rowCount, err)
			continue
		}
		rowCount++

		// Commit in batches of 10000 to avoid holding the transaction too long
		if rowCount%10000 == 0 {
			// v0.9.137: check each error. Previously Begin/Prepare errors were
			// ignored, so a transient failure left stmt nil and the next
			// stmt.Exec panicked, crashing startup mid-migration.
			if err := stmt.Close(); err != nil {
				fmt.Fprintf(os.Stderr, "sqlite: migration: stmt close failed: %v\n", err)
			}
			if err := tx.Commit(); err != nil {
				fmt.Fprintf(os.Stderr, "sqlite: migration: batch commit failed: %v\n", err)
				return
			}
			tx, err = sqliteDB.Begin()
			if err != nil {
				fmt.Fprintf(os.Stderr, "sqlite: migration: begin failed: %v\n", err)
				return
			}
			stmt, err = tx.Prepare(`INSERT INTO buckets
				(ts, bucket_id, instances, min_rtt, ref_rate, best_i, best_alg,
				 rate_best_i, rate_best_v, mv, re, ss, bs, ns,
				 tcp_rmem_min, tcp_rmem_def, tcp_rmem_max)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
			if err != nil {
				fmt.Fprintf(os.Stderr, "sqlite: migration: prepare failed: %v\n", err)
				return
			}
		}
	}

	if err := scanner.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "sqlite: migration: scanner error: %v\n", err)
	}

	stmt.Close()
	if err := tx.Commit(); err != nil {
		fmt.Fprintf(os.Stderr, "sqlite: migration: commit failed: %v\n", err)
		return
	}

	elapsed := time.Since(batchStart)
	fmt.Fprintf(os.Stderr, "sqlite: migration complete — %d rows in %s\n", rowCount, elapsed)
}

// getField safely gets a field by column name from the CSV row.
func getField(fields []string, colIdx map[string]int, col string) string {
	if i, ok := colIdx[col]; ok && i < len(fields) {
		return fields[i]
	}
	return ""
}

// extractAlgArray builds a JSON array string from per-algorithm CSV columns.
// e.g. prefix="mv_" → collects mv_cubic, mv_bbr, mv_htcp, ... into [v1,v2,...]
func extractAlgArray(fields []string, colIdx map[string]int, prefix string) string {
	arr := make([]interface{}, 16)
	for i, alg := range CONGS {
		col := prefix + alg
		val := getField(fields, colIdx, col)
		if val == "" {
			arr[i] = nil
		} else {
			if prefix == "mv_" || prefix == "re_" {
				f, _ := strconv.ParseFloat(val, 64)
				arr[i] = f
			} else {
				n, _ := strconv.Atoi(val)
				arr[i] = n
			}
		}
	}
	data, _ := json.Marshal(arr)
	return string(data)
}

// appendPreVal appends the canonical form of one array element to the
// pre-check hash buffer.  nil is encoded distinctly from any value so a
// nil↔0 transition changes the hash exactly like it changes the JSON.
func appendPreVal(buf []byte, v interface{}) []byte {
	switch t := v.(type) {
	case nil:
		return append(buf, 'n')
	case float64:
		return strconv.AppendFloat(buf, t, 'g', -1, 64)
	case int:
		return strconv.AppendInt(buf, int64(t), 10)
	default:
		return append(buf, fmt.Sprintf("%v", t)...)
	}
}

// snapshotPreHash hashes the exact values that would be serialized into
// the buckets row (mv/re/ss/bs/ns arrays + the scalar fold fields).
// Equal pre-hash ⇔ equal serialized row (up to fnv64 collision — the
// same collision class as v0.9.104's JSON-byte dedup hash).
func snapshotPreHash(mv, re, ss, bs, ns []interface{}, bestI int, bestAlg string,
	inst int, minRtt, refMbps, rateBestV float64) uint64 {
	h := fnv.New64a()
	var buf []byte
	for i := 0; i < 16; i++ {
		buf = appendPreVal(buf, mv[i])
		buf = appendPreVal(buf, re[i])
		buf = appendPreVal(buf, ss[i])
		buf = appendPreVal(buf, bs[i])
		buf = appendPreVal(buf, ns[i])
		buf = append(buf, '|')
	}
	// Same scalar fold as the v0.9.104 JSON hash.
	h.Write(buf)
	fmt.Fprintf(h, "|%d|%s|%d|%g|%g|%g", bestI, bestAlg, inst,
		minRtt, refMbps, rateBestV)
	return h.Sum64()
}

// sqliteThrottleAllows decides whether this collect cycle may write bucket
// rows to SQLite. All hosts in one cycle share the same `now`, so the
// first caller through the gate stamps the cycle time and every other
// caller in the same pass gets the same verdict. A new `now` is allowed
// only once ≥45s have passed (30s cycles → every other cycle writes the
// whole fleet, 60s row resolution — independent of host count/order).
func sqliteThrottleAllows(now int64) bool {
	sqliteWriteMu.Lock()
	defer sqliteWriteMu.Unlock()
	if now == sqliteLastWriteAt {
		return true // same cycle as the stamping call
	}
	if sqliteLastWriteAt != 0 && now-sqliteLastWriteAt < 45 {
		return false
	}
	sqliteLastWriteAt = now
	return true
}

// writeBucketSQLite inserts a bucket snapshot into the SQLite database.
// Called from writeBucketsCSV (dual-write during transition).
func writeBucketSQLite(h hostEntry, now int64, rmemMin, rmemDef, rmemMax int) {
	// v0.9.104 H6: throttle to 60s.
	// v0.9.131: time-based gate (see sqliteLastWriteAt comment) —
	// the old per-call parity counter skipped the same hosts
	// forever whenever the host count was even.
	if !sqliteThrottleAllows(now) {
		return
	}
	if sqliteDB == nil {
		return
	}
	v := h.V
	metrics, _ := v["metrics"].([]interface{})

	mv := make([]interface{}, 16)
	re := make([]interface{}, 16)
	ss := make([]interface{}, 16)
	bs := make([]interface{}, 16)
	ns := make([]interface{}, 16)
	for i := 0; i < 16; i++ {
		var mi map[string]interface{}
		if i < len(metrics) {
			mi, _ = metrics[i].(map[string]interface{})
		}
		if mi == nil {
			mv[i] = nil
			re[i] = nil
			ss[i] = nil
			bs[i] = nil
			ns[i] = nil
		} else {
			mv[i] = toFloat(mi["metric_value"])
			re[i] = toFloat(mi["rate_ema"])
			mc := toInt(mi["metric_count"])
			if mc > 0 || toInt(mi["sockets_alive"]) > 0 || toFloat(mi["rate_ema"]) > 0 {
				ss[i] = toInt(mi["swap_score"])
				bs[i] = toInt(mi["bad_streak"])
				ns[i] = toInt(mi["null_streak"])
			} else {
				ss[i] = nil
				bs[i] = nil
				ns[i] = nil
			}
		}
	}

	bestI := toInt(v["best_i"])
	bestAlg := ""
	if bestI >= 0 && bestI < len(CONGS) {
		bestAlg = CONGS[bestI]
	}
	rateBestI := bestI
	rateBestV := 0.0
	if bestI >= 0 && bestI < len(metrics) {
		mi, _ := metrics[bestI].(map[string]interface{})
		if mi != nil {
			rateBestV = toFloat(mi["rate_ema"])
		}
	}
	minRtt := toFloat(v["min_rtt"])
	refMbps := toFloat(v["max_rate_delivered"]) / bpsToMbps

	// v0.9.108: cheap pre-check BEFORE serialization.  Covers exactly the
	// values that go into the row (arrays + scalar fold); when unchanged,
	// skip the 5x json.Marshal + hashing entirely.
	pre := snapshotPreHash(mv, re, ss, bs, ns, bestI, bestAlg, h.Inst, minRtt, refMbps, rateBestV)
	lastWriteHashMu.Lock()
	prevPre, preSeen := lastPreHash[h.Addr]
	prev, seen := lastWriteHash[h.Addr]
	lastWriteHashMu.Unlock()
	if preSeen && prevPre == pre && seen {
		return // data unchanged — skip serialization + INSERT
	}

	mvJSON, _ := json.Marshal(mv)
	reJSON, _ := json.Marshal(re)
	ssJSON, _ := json.Marshal(ss)
	bsJSON, _ := json.Marshal(bs)
	nsJSON, _ := json.Marshal(ns)

	// v0.9.103: dedup — skip INSERT if data hasn't changed.
	// v0.9.108: the hash VALUE is computed with the exact v0.9.104
	// algorithm (JSON bytes + scalar fold) so lastWriteHash keeps
	// identical semantics and values.
	h64 := fnv.New64a()
	h64.Write(mvJSON)
	h64.Write(reJSON)
	h64.Write(ssJSON)
	h64.Write(bsJSON)
	h64.Write(nsJSON)
	// Fold in scalar fields (exclude ts — it always changes)
	fmt.Fprintf(h64, "|%d|%s|%d|%g|%g|%g", bestI, bestAlg, h.Inst,
		minRtt, refMbps, rateBestV)
	snapHash := h64.Sum64()

	if seen && prev == snapHash {
		// Same hash as a previous successful write — the row is already
		// stored.  Record the pre-hash so future cycles skip serialization.
		lastWriteHashMu.Lock()
		lastPreHash[h.Addr] = pre
		lastWriteHashMu.Unlock()
		return
	}

	sqliteMu.Lock()
	defer sqliteMu.Unlock()
	_, err := sqliteDB.Exec(
		`INSERT INTO buckets
		(ts, bucket_id, instances, min_rtt, ref_rate, best_i, best_alg,
		 rate_best_i, rate_best_v, mv, re, ss, bs, ns,
		 tcp_rmem_min, tcp_rmem_def, tcp_rmem_max)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		now, h.Addr, h.Inst, minRtt,
		refMbps, bestI, bestAlg,
		rateBestI, rateBestV, string(mvJSON), string(reJSON),
		string(ssJSON), string(bsJSON), string(nsJSON),
		rmemMin, rmemDef, rmemMax,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sqlite: insert failed: %v\n", err)
		return
	}
	// Record hashes only after successful INSERT.
	// v0.9.116 fix: nil-guard — writeBucketSQLite can run before
	// initSQLite() has initialized the dedup maps (unit tests reset them
	// to nil via resetSQLiteForTest; any future refactor that misses the
	// sync.Once init would otherwise panic here in production). Reads on
	// nil maps are safe; writes are not.
	lastWriteHashMu.Lock()
	if lastWriteHash == nil {
		lastWriteHash = make(map[string]uint64, 8)
	}
	if lastPreHash == nil {
		lastPreHash = make(map[string]uint64, 8)
	}
	lastWriteHash[h.Addr] = snapHash
	lastPreHash[h.Addr] = pre
	lastWriteHashMu.Unlock()
}

// readBucketsFromSQLite queries bucket snapshots for a given bucket_id and
// time range (span seconds). Returns a slice of bucketSnapshot.
// Falls back to CSV if SQLite is not available.
func readBucketsFromSQLite(bucketID string, span int64) []bucketSnapshot {
	if sqliteDB == nil {
		return readBucketCSV(bucketID, span)
	}
	cutoff := time.Now().Unix() - span
	rows, err := sqliteDB.Query(
		`SELECT ts, instances, min_rtt, ref_rate, best_i, best_alg,
		        mv, re, ss, bs, ns
		 FROM buckets
		 WHERE bucket_id = ? AND ts >= ?
		 ORDER BY ts ASC`,
		bucketID, cutoff)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sqlite: query failed: %v — falling back to CSV\n", err)
		return readBucketCSV(bucketID, span)
	}
	defer rows.Close()

	var snaps []bucketSnapshot
	for rows.Next() {
		var snap bucketSnapshot
		var minRtt, refRate float64
		var bestI int
		var bestAlg, mvJSON, reJSON, ssJSON, bsJSON, nsJSON string
		var instances int
		var ts int64
		if err := rows.Scan(&ts, &instances, &minRtt, &refRate, &bestI, &bestAlg,
			&mvJSON, &reJSON, &ssJSON, &bsJSON, &nsJSON); err != nil {
			continue
		}
		snap.Ts = ts
		snap.Instances = instances
		snap.MinRtt = minRtt
		snap.RefRate = refRate
		snap.BestI = bestI
		snap.BestAlg = bestAlg
		// Parse JSON arrays back into snap arrays
		json.Unmarshal([]byte(mvJSON), &snap.Mv)
		json.Unmarshal([]byte(reJSON), &snap.Re)
		json.Unmarshal([]byte(ssJSON), &snap.Ss)
		json.Unmarshal([]byte(bsJSON), &snap.Bs)
		json.Unmarshal([]byte(nsJSON), &snap.Ns)
		snaps = append(snaps, snap)
	}
	return snaps
}

// readBucketsAllFromSQLite queries all bucket IDs' snapshots within a time span.
// Returns a map keyed by bucket_id → []bucketSnapshot (like readCSVTail).
func readBucketsAllFromSQLite(span int64) map[string][]bucketSnapshot {
	out := map[string][]bucketSnapshot{}
	if sqliteDB == nil {
		return out
	}
	cutoff := time.Now().Unix() - span
	rows, err := sqliteDB.Query(
		`SELECT ts, bucket_id, instances, min_rtt, ref_rate, best_i, best_alg,
		        mv, re, ss, bs, ns
		 FROM buckets
		 WHERE ts >= ?
		 ORDER BY ts ASC`,
		cutoff)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sqlite: query all failed: %v\n", err)
		return out
	}
	defer rows.Close()

	for rows.Next() {
		var snap bucketSnapshot
		var minRtt, refRate float64
		var bestI int
		var bestAlg, mvJSON, reJSON, ssJSON, bsJSON, nsJSON, bucketID string
		var instances int
		var ts int64
		if err := rows.Scan(&ts, &bucketID, &instances, &minRtt, &refRate,
			&bestI, &bestAlg, &mvJSON, &reJSON, &ssJSON, &bsJSON, &nsJSON); err != nil {
			continue
		}
		snap.Ts = ts
		snap.Instances = instances
		snap.MinRtt = minRtt
		snap.RefRate = refRate
		snap.BestI = bestI
		snap.BestAlg = bestAlg
		json.Unmarshal([]byte(mvJSON), &snap.Mv)
		json.Unmarshal([]byte(reJSON), &snap.Re)
		json.Unmarshal([]byte(ssJSON), &snap.Ss)
		json.Unmarshal([]byte(bsJSON), &snap.Bs)
		json.Unmarshal([]byte(nsJSON), &snap.Ns)
		out[bucketID] = append(out[bucketID], snap)
	}
	return out
}

// pruneSQLiteOld removes rows older than `days` days. Called periodically
// to prevent the database from growing unboundedly.
func pruneSQLiteOld(days int) {
	if sqliteDB == nil {
		return
	}
	cutoff := time.Now().Unix() - int64(days*86400)
	sqliteMu.Lock()
	defer sqliteMu.Unlock()

	// Stage 1: age-based prune
	result, err := sqliteDB.Exec("DELETE FROM buckets WHERE ts < ?", cutoff)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sqlite: prune failed: %v\n", err)
		return
	}
	if n, _ := result.RowsAffected(); n > 0 {
		fmt.Fprintf(os.Stderr, "sqlite: pruned %d rows older than %d days\n", n, days)
	}

	// v0.9.103: Stage 2 — hard cap at 50MB
	if fi, err := os.Stat(sqlitePath()); err == nil && fi.Size() > sqliteMaxBytes {
		hourCutoff := time.Now().Unix() - 3600
		sqliteDB.Exec("DELETE FROM buckets WHERE ts < ?", hourCutoff)
		sqliteDB.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
		fmt.Fprintf(os.Stderr, "sqlite: size cap triggered (%dMB > %dMB) — pruned to 1h\n",
			fi.Size()/1024/1024, sqliteMaxBytes/1024/1024)
	}

	// v0.9.103: Stage 3 — VACUUM to reclaim freed pages
	sqliteDB.Exec("VACUUM")
}

// resetSQLiteForTest — closes the DB and resets all package-level state.
// Only intended for unit tests that need to re-init from a clean slate.
// NOT called in production.
func resetSQLiteForTest() {
	if sqliteDB != nil {
		sqliteDB.Close()
	}
	sqliteDB = nil
	lastWriteHash = nil
	lastPreHash = nil
	// Note: sqliteOnce cannot be reset without reassignment, so tests
	// that need a fresh init must run in a separate process or use
	// build tags to swap the initOnce.
}
