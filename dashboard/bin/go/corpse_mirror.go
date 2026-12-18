// ============================================================================
// corpse_mirror.go — v0.9.135-lean: O(1)-per-cycle corpse generations
//
// WHY THIS EXISTS (v0.9.134 behavior):
//   readCorpseCarriedRaw() opens EVERY remote_host_map generation, walks its
//   ENTIRE key set via BPF_MAP_GET_NEXT_KEY, and re-fetches every
//   corpse-carried label's value bytes — every 30s cycle. Cost is
//   O(generations × keys) syscalls per cycle, and map generations are never
//   deleted, so per-cycle CPU grows linearly over host uptime. On the fleet
//   (1 vCPU VPS, tuner reloads accumulate generations) this is a primary
//   CPU-burn source that keeps getting worse.
//
// PRESERVED INVARIANT (the user-visible contract):
//   "The corpse contains data the dashboard needs." Corpse-carried labels
//   must remain on the leaderboard, fresh, every cycle. This mirror does NOT
//   drop or prune corpse data. It changes WHERE the bytes are read from:
//
//   1. A generation is fully read (key walk + all values) exactly ONCE,
//      when first discovered — mirrored into memory.
//   2. Every cycle, feeds are served from the mirror: zero syscalls for
//      unchanged generations. selectCorpseCarried() is UNCHANGED, so the
//      selected output is bit-identical (same labels, same values, same
//      Gen ranks, same newest-carrier-wins rule).
//   3. The collector is the ONLY writer to a corpse (the owning tuner is
//      gone; a new tuner gets a new map). All writes flow through
//      mapUpdateBytes(), which calls noteCorpseWriteback() so the mirror
//      reflects the exact bytes written THIS cycle — the v0.9.131 freshness
//      invariant ("a streak/tracker patch a corpse received seconds ago is
//      on the leaderboard THIS cycle") holds exactly.
//   4. Defense in depth: one generation per cycle (round-robin) is
//      re-verified against the kernel (full key walk + value compare).
//      Drift (kernel-side surprise, map ID reuse, external writer) forces
//      a full reload of THAT generation. With G generations, every
//      generation is hard-verified every G cycles; the data path itself is
//      never stale because of (3).
//
// NET EFFECT: per-cycle corpse syscalls drop from O(G×K) to O(K) for one
// verification generation — a G-fold reduction — with identical dashboard
// output. The live generation (rank 0) is always dumped fresh from the
// kernel exactly as before (readBPFMap's step (1) is untouched).
//
// DISABLE: BPFTUNE_CORPSE_MIRROR=0 falls back to readCorpseCarriedRaw
// (v0.9.134 behavior) for A/B testing.
// ============================================================================

package main

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// genMirror is the in-memory image of one (corpse) remote_host_map
// generation. values is keyed by the hex string of the 16-byte map key.
type genMirror struct {
	mapID    int
	keys     [][]byte          // full key set, walk order (frozen between deaths)
	values   map[string][]byte // hex(key) -> value bytes (sizeofRemoteHost)
	loaded   time.Time
	verified time.Time
}

var (
	corpseMirrorMu      sync.Mutex
	corpseMirrors       = map[int]*genMirror{} // mapID -> mirror
	corpseMirrorOrder   []int                  // mapIDs in rank order (newest corpse first), for round-robin verify
	corpseMirrorCursor  int                    // round-robin verification cursor
	corpseMirrorEnabled = os.Getenv("BPFTUNE_CORPSE_MIRROR") != "0"

	// verifyBudget: how many generations to hard-verify per cycle.
	// 1 => full sweep every G cycles. 0 would disable verification (not
	// recommended; kept configurable for tests).
	corpseMirrorVerifyPerCycle = 1

	// corpseMirrorStats is surfaced in /api/status diagnostics.
	corpseMirrorStats struct {
		Generations int    `json:"generations"`
		Keys        int    `json:"mirrored_keys"`
		Reloads     int    `json:"reload_count"`
		DriftsFound int    `json:"drift_found"`
		Writebacks  int    `json:"writeback_notes"`
		LastVerify  string `json:"last_verify_at"`
	}
)

// corpseMirrorEnabledNow is the seam tests use to force the fallback path.
var corpseMirrorEnabledNow = func() bool { return corpseMirrorEnabled }

// Seams for tests: swap the kernel-touching loaders for fakes so the
// mirror logic is unit-testable without BPF.
var (
	loadGenerationMirrorFn   = loadGenerationMirror
	verifyGenerationMirrorFn = verifyGenerationMirror
)

// loadGenerationMirror does the one-time full read of a generation: opens a
// verified fd, walks the key set, fetches EVERY key's value. This is the
// same syscall pattern v0.9.134 paid for ALL generations EVERY cycle; here
// it is paid once per generation lifetime.
func loadGenerationMirror(mapID int) *genMirror {
	fd, info, err := bpfMapGetFDByIDVerified(uint32(mapID), "remote_host")
	if err != nil {
		return nil
	}
	if info.KeySize != 16 || info.ValueSize != sizeofRemoteHost {
		bpfCloseFD(fd)
		return nil // wrong geometry — same contract as readCorpseCarriedRaw
	}
	defer bpfCloseFD(fd)

	m := &genMirror{mapID: mapID, values: map[string][]byte{}, loaded: time.Now()}
	nextKey := make([]byte, 16)
	var curKey []byte
	for {
		ok, err := bpfMapGetNextKey(fd, curKey, nextKey)
		if err != nil || !ok {
			break
		}
		k := make([]byte, 16)
		copy(k, nextKey)
		m.keys = append(m.keys, k)
		curKey = append(curKey[:0], nextKey...)
	}
	for _, k := range m.keys {
		v := make([]byte, sizeofRemoteHost)
		if err := bpfMapLookupElem(fd, k, v); err != nil {
			continue // key vanished mid-load; verification sweep will heal
		}
		m.values[fmt.Sprintf("%x", k)] = v
	}
	return m
}

// verifyGenerationMirror re-walks one generation and compares keys+values
// with the mirror. Returns true when the mirror still matches the kernel.
// On mismatch the mirror is reloaded from the kernel (full read) so the
// next cycle serves true bytes.
func verifyGenerationMirror(m *genMirror) bool {
	fd, info, err := bpfMapGetFDByIDVerified(uint32(m.mapID), "remote_host")
	if err != nil {
		return false // unreadable this cycle — keep mirror (same skip rule as v134)
	}
	if info.KeySize != 16 || info.ValueSize != sizeofRemoteHost {
		bpfCloseFD(fd)
		return false
	}
	defer bpfCloseFD(fd)

	// Key-set walk.
	var keys [][]byte
	nextKey := make([]byte, 16)
	var curKey []byte
	for {
		ok, err := bpfMapGetNextKey(fd, curKey, nextKey)
		if err != nil || !ok {
			break
		}
		k := make([]byte, 16)
		copy(k, nextKey)
		keys = append(keys, k)
		curKey = append(curKey[:0], nextKey...)
	}
	if len(keys) != len(m.keys) {
		corpseMirrorStats.DriftsFound++
		return false
	}
	for i := range keys {
		if string(keys[i]) != string(m.keys[i]) {
			corpseMirrorStats.DriftsFound++
			return false
		}
	}
	// Value compare (all keys — this is the hard verification).
	for _, k := range keys {
		v := make([]byte, sizeofRemoteHost)
		if err := bpfMapLookupElem(fd, k, v); err != nil {
			corpseMirrorStats.DriftsFound++
			return false
		}
		if old, ok := m.values[fmt.Sprintf("%x", k)]; !ok || string(old) != string(v) {
			corpseMirrorStats.DriftsFound++
			return false
		}
	}
	m.verified = time.Now()
	return true
}

// syncCorpseMirrors reconciles the mirror set with the current mapIDs
// (rank order: mapIDs[0] = live/newest, [1:] = corpses), loads new
// generations, drops vanished ones, and spends the verification budget.
// Returns the corpse mirrors in rank order.
func syncCorpseMirrors(mapIDs []int) []*genMirror {
	corpseMirrorMu.Lock()
	defer corpseMirrorMu.Unlock()

	now := time.Now()
	live := map[int]bool{}
	var order []*genMirror
	for rank, id := range mapIDs {
		if rank == 0 {
			continue // live generation — always dumped fresh by readBPFMap
		}
		live[id] = true
		if m, ok := corpseMirrors[id]; ok {
			order = append(order, m)
			continue
		}
		m := loadGenerationMirrorFn(id)
		if m == nil {
			continue // unreadable — skip this cycle, same rule as v134
		}
		corpseMirrors[id] = m
		corpseMirrorStats.Reloads++
		order = append(order, m)
	}
	// Drop vanished generations. NOTE: this drops the KERNEL VIEW only.
	// Labels and history already extracted from that generation persist in
	// buckets.v2.csv / SQLite / rendered charts — the dashboard keeps the
	// data. The map itself is gone; nobody can read it, mirror or not.
	for id := range corpseMirrors {
		if !live[id] {
			delete(corpseMirrors, id)
		}
	}
	// Round-robin hard verification (defense in depth; see header note 4).
	order2 := append([]*genMirror(nil), order...)
	corpseMirrorOrder = corpseMirrorOrder[:0]
	for _, m := range order2 {
		corpseMirrorOrder = append(corpseMirrorOrder, m.mapID)
	}
	if len(order2) > 0 && corpseMirrorVerifyPerCycle > 0 {
		for n := 0; n < corpseMirrorVerifyPerCycle && n < len(order2); n++ {
			if corpseMirrorCursor >= len(order2) {
				corpseMirrorCursor = 0
			}
			m := order2[corpseMirrorCursor]
			if !verifyGenerationMirrorFn(m) {
				if fresh := loadGenerationMirrorFn(m.mapID); fresh != nil {
					corpseMirrors[m.mapID] = fresh
					fresh.verified = now
					// replace in order
					for i := range order2 {
						if order2[i] == m {
							order2[i] = fresh
							break
						}
					}
				}
			}
			corpseMirrorCursor++
		}
		corpseMirrorStats.LastVerify = now.UTC().Format(time.RFC3339)
	}
	// stats
	totalKeys := 0
	for _, m := range order2 {
		totalKeys += len(m.keys)
	}
	corpseMirrorStats.Generations = len(order2)
	corpseMirrorStats.Keys = totalKeys
	return order2
}

// readCorpseCarriedMirrored serves the SAME selection as v0.9.134's
// readCorpseCarriedRaw, but from the mirror. Feeds are rank-ordered so
// selectCorpseCarried's newest-carrier-wins rule is unchanged; lookup
// answers from mirrored bytes (a copy, matching the v134 contract that
// callers may hold/modify the returned slice).
func readCorpseCarriedMirrored(mapIDs []int, liveLabels map[string]bool) []hostEntry {
	mirrors := syncCorpseMirrors(mapIDs)
	feeds := make([]corpseMapFeed, 0, len(mirrors))
	for i, m := range mirrors {
		rank := i + 1
		f := corpseMapFeed{rank: rank}
		f.label = func(key []byte) (string, bool) { return rawKeyToFinalLabel(key) }
		f.lookup = func(key []byte) ([]byte, bool) {
			v, ok := m.values[fmt.Sprintf("%x", key)]
			if !ok || len(v) != sizeofRemoteHost {
				return nil, false
			}
			out := make([]byte, len(v))
			copy(out, v)
			return out, true
		}
		// Serve the key set snapshot (copy-of-slice is enough: callers do
		// not mutate keys, and selectCorpseCarried only reads them).
		f.keys = m.keys
		feeds = append(feeds, f)
	}
	return selectCorpseCarried(feeds, liveLabels)
}

// noteCorpseWriteback is called by mapUpdateBytes after a SUCCESSFUL map
// update so the mirror reflects the exact bytes written this cycle. This is
// what keeps mirrored corpse data fresh without re-reading the map: the
// collector is the only corpse writer. keyArgs mirror the writeback's own
// key encoding (hex string args, same as mapUpdateBytes).
func noteCorpseWriteback(mapID int, keyArgs []string, buf []byte) {
	if len(buf) != sizeofRemoteHost {
		return
	}
	key, err := hexArgsToBytes(keyArgs)
	if err != nil || len(key) != 16 {
		return
	}
	corpseMirrorMu.Lock()
	defer corpseMirrorMu.Unlock()
	m, ok := corpseMirrors[mapID]
	if !ok {
		return // live generation or unknown map — nothing mirrored
	}
	v := make([]byte, len(buf))
	copy(v, buf)
	khex := fmt.Sprintf("%x", key)
	_, had := m.values[khex]
	m.values[khex] = v
	if !had {
		// A brand-new key appeared via writeback (unexpected for corpses:
		// writeback patches existing hosts). Register it so the key set
		// stays consistent until the next verification sweep.
		m.keys = append(m.keys, key)
	}
	corpseMirrorStats.Writebacks++
}
