package recipes

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"joinery-agent/primitives"
)

// Recipe disk_headroom: the node warns itself when its disk is nearly full
// (specs/disk_headroom_and_unit_diagnosis.md § 10).
//
// A CHECK-ONLY recipe (NoRepair). The check is host_report (observe, no
// parameters): the site filesystem's available and total bytes. There is no
// repair, because there is no safe automatic answer to a full disk — deleting
// things unattended is worse than the disease. On the first failing check the
// loop opens a case; the case closes itself when the check passes, as every
// case does. A node with no management node still gets the warning: the case
// renders on its own admin, which is the whole reason this lives on the node.
//
// The rule, compiled and deliberately simple:
//
//   - FAIL when available bytes are under 10% of the filesystem's size, or
//     under 5 GiB, whichever is met first.
//   - PASS otherwise.
//   - On a host with a data root (/srv/joinery, a filesystem of its own that
//     holds the sites' data, the database and Docker's; host_report's
//     disk_pool), each disk has the floor that fits what it holds, and either
//     failing fails: the root disk never shows the data root filling.
//     The data root FAILS under 10% available, or under 5 GiB, or on a data
//     root smaller than 20 GiB under a quarter of its size: a 2 GiB data
//     root on a small machine is not nearly full while it is nearly empty.
//     The root disk beside it keeps the disk's own rule, unless the data root
//     was made for a bare-metal server (joinery_data_root.sh create --server;
//     disk_pool.root_keeps_bytes, host_report 1.56). That root disk holds the
//     system and the code and nothing that grows with the site, and the data
//     root grows until it has root_keeps_bytes (3 GiB) left, so a share of
//     its size says nothing: it FAILS under 1 GiB available. The 2 GiB
//     between is what ordinary life takes and gives back (a failed upgrade's
//     copies of the code, logs, an update that brings a new kernel), so none
//     of those opens a case by itself.
//   - UNKNOWN when either figure is unknown or the report is unreadable (an
//     agent whose host_report.sh predates avail_bytes, a machine df cannot
//     answer for). Unknown opens nothing.
//
// No slope, no history: the node holds no series and this is not the place to
// build one. That asymmetry with anything the plane might compute is on
// purpose; nobody should "fix" it by adding a trend here.
//
// Available bytes, not total minus used: the difference is the root-reserved
// blocks, which an ordinary writer cannot use — 2.4 GiB on the node whose
// weekly full filled its disk on 2026-09-22.
//
// See the package header for the hostile-caller review; this recipe adds no
// surface to it. Its one word is reviewed in observe_host_report.go, and it
// runs nothing that changes the machine.
func init() {
	Register(Recipe{
		Name:        "disk_headroom",
		Description: "The disk has at least 10% and at least 5 GiB available (a server's root disk beside its data root: 1 GiB; a small data root: a quarter of its size); otherwise open a case (no repair).",
		// Hourly, not every tick: host_report scans a day of the system journal
		// on each run, and a hard floor on free space does not change in ten
		// minutes. Under the floor the case is already open and updates hourly.
		MinInterval: time.Hour,
		CheckWord:   "host_report",
		NoRepair:    true,
		Check: func(ctx context.Context, env *Env) Verdict {
			result, err := env.Run(ctx, "host_report")
			return diskHeadroomVerdict(result, err)
		},
	})
}

const (
	// diskHeadroomFloorBytes: under this much available is a failing disk,
	// whatever its size.
	diskHeadroomFloorBytes = 5 * 1024 * 1024 * 1024
	// diskHeadroomFloorPercent: under this share of the filesystem available
	// is a failing disk, however large the disk.
	diskHeadroomFloorPercent = 10
	// diskHeadroomServerRoot: the floor of a bare-metal server's root disk
	// beside its data root. joinery_data_root.sh's SERVER_KEEPS (3 GiB) is
	// this plus the 2 GiB the system's ordinary life needs.
	diskHeadroomServerRoot = 1024 * 1024 * 1024
)

// diskHeadroomVerdict reads a host_report result into a verdict.
func diskHeadroomVerdict(result map[string]interface{}, err error) Verdict {
	if err != nil {
		if primitives.Refused(err) {
			return Verdict{Unknown, "host_report refused: " + err.Error()}
		}
		return Verdict{Unknown, "host_report failed: " + err.Error()}
	}
	output, _ := result["output"].(string)
	var report struct {
		Disk     diskFigures     `json:"disk"`
		DiskPool json.RawMessage `json:"disk_pool"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &report); err != nil {
		return Verdict{Unknown, "host_report output is not the JSON object it should be"}
	}
	verdict := diskFiguresVerdict("the disk", report.Disk)
	// The host's data root (/srv/joinery on a filesystem of its own,
	// host_report 1.17's disk_pool): the root disk never shows it filling,
	// since its file is allocated whole. Each has its own floor; either
	// failing fails.
	var pool diskFigures
	if len(report.DiskPool) > 0 && report.DiskPool[0] == '{' && json.Unmarshal(report.DiskPool, &pool) == nil {
		pv := dataRootVerdict(pool)
		// A data root made for a bare-metal server says what its root disk
		// keeps: that root disk is judged as what it then is.
		if keeps, ok := byteCount(pool.RootKeeps); ok && keeps > 0 {
			verdict = serverRootVerdict(report.Disk)
		}
		switch {
		case pv.Kind == Fail && verdict.Kind == Fail:
			verdict = Verdict{Fail, verdict.Reason + "; " + pv.Reason}
		case pv.Kind == Fail:
			verdict = pv
		case verdict.Kind == Fail:
		case pv.Kind == Pass && verdict.Kind == Pass:
			verdict = Verdict{Pass, verdict.Reason + "; the data root: " + pv.Reason}
		}
	}
	return verdict
}

type diskFigures struct {
	Avail json.RawMessage `json:"avail_bytes"`
	Total json.RawMessage `json:"total_bytes"`
	// RootKeeps: on a data root, what its root disk keeps free (0 or absent
	// where it was made with no figure).
	RootKeeps json.RawMessage `json:"root_keeps_bytes"`
}

// diskFiguresVerdict applies the floor to one filesystem's figures.
func diskFiguresVerdict(what string, d diskFigures) Verdict {
	avail, okA := byteCount(d.Avail)
	total, okT := byteCount(d.Total)
	if !okA || !okT || total == 0 {
		return Verdict{Unknown, what + "'s available or total bytes are unknown"}
	}
	pct := float64(avail) * 100 / float64(total)
	figures := fmt.Sprintf("%s available of %s (%.1f%%)", humanBytes(avail), humanBytes(total), pct)
	if avail < diskHeadroomFloorBytes || pct < diskHeadroomFloorPercent {
		return Verdict{Fail, what + " is nearly full: " + figures}
	}
	return Verdict{Pass, figures}
}

// serverRootVerdict: the root disk of a bare-metal server whose data is on a
// data root. A fixed floor and no share: what it holds does not grow with its size.
func serverRootVerdict(d diskFigures) Verdict {
	avail, okA := byteCount(d.Avail)
	total, okT := byteCount(d.Total)
	if !okA || !okT || total == 0 {
		return Verdict{Unknown, "the disk's available or total bytes are unknown"}
	}
	figures := fmt.Sprintf("%s available of %s (%.1f%%)", humanBytes(avail), humanBytes(total), float64(avail)*100/float64(total))
	if avail < diskHeadroomServerRoot {
		return Verdict{Fail, "the disk is nearly full: " + figures}
	}
	return Verdict{Pass, figures}
}

// dataRootVerdict: the data root's floor. The disk's own rule, with the byte
// floor no more than a quarter of the data root's size.
func dataRootVerdict(d diskFigures) Verdict {
	avail, okA := byteCount(d.Avail)
	total, okT := byteCount(d.Total)
	if !okA || !okT || total == 0 {
		return Verdict{Unknown, "the data root's available or total bytes are unknown"}
	}
	floor := uint64(diskHeadroomFloorBytes)
	if total/4 < floor {
		floor = total / 4
	}
	pct := float64(avail) * 100 / float64(total)
	figures := fmt.Sprintf("%s available of %s (%.1f%%)", humanBytes(avail), humanBytes(total), pct)
	if avail < floor || pct < diskHeadroomFloorPercent {
		return Verdict{Fail, "the data root is nearly full: " + figures}
	}
	return Verdict{Pass, figures}
}

// byteCount reads a JSON non-negative integer; the string "unknown", a
// negative, a fraction or anything else is not a count.
func byteCount(raw json.RawMessage) (uint64, bool) {
	var n uint64
	if len(raw) == 0 || json.Unmarshal(raw, &n) != nil {
		return 0, false
	}
	return n, true
}

// humanBytes is a byte count as a short readable figure, in binary units.
func humanBytes(n uint64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	v := float64(n)
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}
