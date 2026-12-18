// ============================================================================
// render_incremental.go — v0.9.135-lean: incremental slow charts (7d/all)
//
// WHY (measured, see audit): renderSlowToDisk re-streams the ENTIRE
// buckets.v2.csv every run — 10-30s of CPU (measured 10.2s in the A/B
// benchmark at the 5-minute tick) — and it runs every 6h AND at every
// collector start. On a 1-vCPU fleet node that is a 100%-CPU spike; with
// the v0.9.104-era watchdog (CPU>80% kill) it fed restart loops.
//
// WHAT: buckets.v2.csv is append-only between daily rotations. The binned
// series accumulators (binAcc) are pure adders, so a checkpoint of
// (file size, mtime, accumulated bins) lets the next render:
//   1. evict bins that are now fully outside every span window,
//   2. scan ONLY the appended region (seek to checkpoint offset),
//   3. finalize exactly as before.
// After a rotation (file smaller than checkpoint) the full pass runs, as
// today. Output is bit-identical for the "all" range (no span cutoff) and
// for every bin except the single leading boundary bin of a spanned range
// (7d), which may retain up to one bin-width (60s) of rows that a fresh
// pass would now exclude — a cosmetic, transient edge on the far-left of
// the chart, traded for a 10-30s CPU spike removed. See
// test_slow_render_incremental for the exactness contract.
//
// DISABLE: BPFTUNE_INCREMENTAL_SLOW_RENDER=0 restores the v0.9.134 full
// re-stream every render.
// ============================================================================

package main

import (
	"os"
	"time"
)

// slowRangeCfg mirrors the per-range streaming configuration (span 0 =
// unlimited). Shared between streamCSVToSeries and the stale-bin evictor.
type slowRangeCfg struct {
	span  int64 // 0 = unlimited
	width int64
}

type slowRenderCheckpoint struct {
	size      int64
	mtimeNano int64
	bins      map[string]map[string]map[int64]*binAcc
}

var (
	slowRenderCkpt slowRenderCheckpoint // zero value: valid=false equivalent (size 0 + nil bins)
	slowRenderInc  = os.Getenv("BPFTUNE_INCREMENTAL_SLOW_RENDER") != "0"

	// slowRenderStats is surfaced in /api/status diagnostics.
	slowRenderStats struct {
		Incremental int64  `json:"incremental_runs"`
		FullRuns    int64  `json:"full_runs"`
		RowsSkipped int64  `json:"rows_skipped"`
		LastMode    string `json:"last_mode"`
	}
)

// slowRenderSeedinng decides whether the checkpoint can seed this render
// and returns the byte offset to resume from. A file that shrank or was
// replaced (rotation) forces a full pass.
func slowRenderSeedOffset(curSize, curMtime int64) (int64, map[string]map[string]map[int64]*binAcc, bool) {
	if !slowRenderInc || slowRenderCkpt.bins == nil {
		return 0, nil, false
	}
	if curSize < slowRenderCkpt.size || curMtime < slowRenderCkpt.mtimeNano {
		return 0, nil, false // rotated / rewritten — full pass
	}
	return slowRenderCkpt.size, slowRenderCkpt.bins, true
}

// slowRenderSave stores the checkpoint after a successful pass. bins maps
// are retained (finalizeSeriesFromBins only reads them).
func slowRenderSave(size, mtimeNano int64, bins map[string]map[string]map[int64]*binAcc) {
	if !slowRenderInc {
		return
	}
	slowRenderCkpt = slowRenderCheckpoint{size: size, mtimeNano: mtimeNano, bins: bins}
}

// evictStaleBinsTyped drops bins whose whole window is now outside the
// span of every range, bounding retained memory and mirroring the
// fresh-pass span filter for all fully-stale bins.
func evictStaleBinsTyped(bins map[string]map[string]map[int64]*binAcc, slowRanges map[string]slowRangeCfg, now int64) {
	for _, rngBins := range bins {
		for rngName, binMap := range rngBins {
			cfg, ok := slowRanges[rngName]
			if !ok || cfg.span <= 0 {
				continue // "all" range — never evicts
			}
			for bi, b := range binMap {
				if (bi+1)*cfg.width <= now-cfg.span {
					delete(binMap, bi)
				}
				_ = b
			}
		}
	}
}

var slowRenderNow = func() int64 { return time.Now().Unix() }
