package primitives

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// follow_plane_upgrade_source: take this site's releases from the management
// node this agent is enrolled with.
//
// A site upgrades from its own upgrade_source setting, and nothing else may say
// where its releases come from: apply_update takes no parameters for exactly
// that reason. When a fleet moves to a new management node, a site whose
// setting still names the old one keeps reinstalling the old one's last
// release, and the only ways to change it were the site's own settings page
// (held back while the admin's vault is locked) or a shell. A site stuck on an
// old release could not even be given a better page, because the page arrives
// with the release it cannot get.
//
// THIS WORD TAKES NO PARAMETERS. The value is the address of the management
// node this agent is enrolled with, read from its own identity
// (ExecEnv.PlaneURL) — the plane cannot name another. It is written only after
// that address answers as a release source (utils/upgrade?serve-upgrade=1 names
// a version), so a site is never pointed at a node with nothing to give it.
//
// IT RUNS IN THE AGENT, NOT IN A SITE SCRIPT. Every other settings word runs a
// node-side PHP script that owns its setting names. This one cannot: the sites
// that need it are the ones whose code is too old to carry a new script. The
// one setting name is compiled in here, as the scripts compile theirs.
//
// HOSTILE-CALLER REVIEW. The worst a compromised management node achieves is
// pointing the site at itself, which it already is. Every archive an upgrade
// downloads is still checked against the release key compiled into the site
// and the agent, wherever it came from, so a source chooses only where a
// verified release is fetched. The setting is vault-gated on the settings page;
// this word does not go through that page, by the owner's decision (12-06), and
// for this one setting only.
func init() {
	Register(Primitive{
		Name:        "follow_plane_upgrade_source",
		Class:       ClassOperate,
		Description: "Set this site's upgrade source to the management node this agent is enrolled with, if it serves releases.",
		Params:      nil,
		Run:         runFollowPlaneUpgradeSource,
		Timeout:     1 * time.Minute,
	})
}

// upgradeSourceSetting is the one setting this word writes.
const upgradeSourceSetting = "upgrade_source"

// upgradeSourcePattern is settings.json's own validation for the setting:
// https, a host name, an optional port, nothing else.
var upgradeSourcePattern = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]+)?$`)

// releaseOffer asks a source what release it offers; the version, or why not.
type releaseOffer func(ctx context.Context, source string) (string, error)

func runFollowPlaneUpgradeSource(ctx context.Context, env *ExecEnv, _ Params) (map[string]interface{}, error) {
	if env == nil || env.PlaneURL == nil {
		return nil, refusedf("this agent cannot read which management node it is enrolled with")
	}
	if env.SiteRoot == "" || env.DB == nil {
		return nil, refusedf("this machine has no site, so it has no upgrade source to set")
	}
	plane, err := env.PlaneURL()
	if err != nil {
		return nil, refusedf("%v", err)
	}
	db, err := env.DB()
	if err != nil {
		return nil, refusedf("the site's database cannot be reached: %v", err)
	}
	return followPlaneUpgradeSource(ctx, db, plane, askReleaseOffer)
}

// followPlaneUpgradeSource is the body, with the database and the offer
// question as arguments so the rules can be exercised.
func followPlaneUpgradeSource(ctx context.Context, db *sql.DB, plane string, offer releaseOffer) (map[string]interface{}, error) {
	source, err := upgradeSourceFrom(plane)
	if err != nil {
		return nil, refusedf("%v", err)
	}
	var previous string
	if err := db.QueryRowContext(ctx,
		"SELECT stg_value FROM stg_settings WHERE stg_name = $1", upgradeSourceSetting).Scan(&previous); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, refusedf("this site has no %s setting to change", upgradeSourceSetting)
		}
		return nil, fmt.Errorf("reading %s: %w", upgradeSourceSetting, err)
	}
	result := map[string]interface{}{"previous": previous, "upgrade_source": source}
	if strings.TrimRight(strings.TrimSpace(previous), "/") == source {
		result["changed"] = false
		return result, nil
	}
	version, err := offer(ctx, source)
	if err != nil {
		return nil, refusedf("%s does not serve releases, so the site is left on %s: %v", source, previous, err)
	}
	var written string
	if err := db.QueryRowContext(ctx,
		"UPDATE stg_settings SET stg_value = $1 WHERE stg_name = $2 RETURNING stg_value",
		source, upgradeSourceSetting).Scan(&written); err != nil {
		return nil, fmt.Errorf("writing %s: %w", upgradeSourceSetting, err)
	}
	result["changed"] = true
	result["offered"] = version
	return result, nil
}

// upgradeSourceFrom is the enrolled plane's address as the setting holds one:
// scheme and host (and port), nothing after.
func upgradeSourceFrom(plane string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(plane))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("the management node's address %q cannot be read", plane)
	}
	source := "https://" + u.Host
	if u.Scheme != "https" || !upgradeSourcePattern.MatchString(source) {
		return "", fmt.Errorf("the management node's address %q is not an https host, which is all an upgrade source may be", plane)
	}
	return source, nil
}

// askReleaseOffer is the question an upgrade asks first.
func askReleaseOffer(ctx context.Context, source string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source+"/utils/upgrade?serve-upgrade=1", nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("it answered %d", resp.StatusCode)
	}
	var offer struct {
		SystemVersion string `json:"system_version"`
	}
	if err := json.Unmarshal(body, &offer); err != nil || !versionPattern.MatchString(offer.SystemVersion) {
		return "", errors.New("it answered, but named no release")
	}
	return offer.SystemVersion, nil
}
