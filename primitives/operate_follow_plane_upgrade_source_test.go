package primitives

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
)

// follow_plane_upgrade_source: a site left pointing at an old management node
// is moved to the one its agent is enrolled with, and never anywhere else.

func upgradeSourceDB(t *testing.T, previous string, allowWrite bool) DBProvider {
	t.Helper()
	answers := map[string]fakeRows{
		"SELECT stg_value FROM stg_settings": {columns: []string{"stg_value"}, rows: [][]driver.Value{{previous}}},
	}
	if allowWrite {
		answers["UPDATE stg_settings"] = fakeRows{columns: []string{"stg_value"}, rows: [][]driver.Value{{"https://dev.getjoinery.com"}}}
	}
	return fakeDB(answers, nil)
}

func offers(version string, err error) releaseOffer {
	return func(context.Context, string) (string, error) { return version, err }
}

func TestAStaleSourceIsMovedToTheEnrolledPlane(t *testing.T) {
	db, _ := upgradeSourceDB(t, "https://getjoinery.com", true)()
	res, err := followPlaneUpgradeSource(context.Background(), db, "https://dev.getjoinery.com/", offers("0.8.732", nil))
	if err != nil {
		t.Fatal(err)
	}
	if res["changed"] != true || res["upgrade_source"] != "https://dev.getjoinery.com" || res["previous"] != "https://getjoinery.com" {
		t.Fatalf("unexpected result %v", res)
	}
}

func TestASourceAlreadyRightIsLeftAlone(t *testing.T) {
	db, _ := upgradeSourceDB(t, "https://dev.getjoinery.com/", false)()
	res, err := followPlaneUpgradeSource(context.Background(), db, "https://dev.getjoinery.com", offers("", errors.New("not asked")))
	if err != nil {
		t.Fatalf("nothing should be written or asked: %v", err)
	}
	if res["changed"] != false {
		t.Fatalf("unexpected result %v", res)
	}
}

func TestAPlaneThatServesNoReleasesIsNotFollowed(t *testing.T) {
	db, _ := upgradeSourceDB(t, "https://getjoinery.com", false)()
	_, err := followPlaneUpgradeSource(context.Background(), db, "https://dev.getjoinery.com", offers("", errors.New("it answered 404")))
	if err == nil || !Refused(err) || !strings.Contains(err.Error(), "does not serve releases") {
		t.Fatalf("a plane with nothing to give must not be followed; got %v", err)
	}
}

func TestOnlyAnHTTPSHostIsWritten(t *testing.T) {
	for _, plane := range []string{"http://dev.getjoinery.com", "not a url", "https://bad_host!/"} {
		db, _ := upgradeSourceDB(t, "https://getjoinery.com", false)()
		if _, err := followPlaneUpgradeSource(context.Background(), db, plane, offers("0.8.732", nil)); err == nil || !Refused(err) {
			t.Fatalf("plane %q must be refused; got %v", plane, err)
		}
	}
	if got, err := upgradeSourceFrom("https://dev.getjoinery.com:8443/some/path"); err != nil || got != "https://dev.getjoinery.com:8443" {
		t.Fatalf("a plane address keeps only its scheme, host and port; got %q %v", got, err)
	}
}

func TestTheWordTakesNoParameters(t *testing.T) {
	p, ok := Lookup("follow_plane_upgrade_source")
	if !ok {
		t.Fatal("follow_plane_upgrade_source is not registered")
	}
	if len(p.Params) != 0 {
		t.Fatal("the plane must not be able to name a source: no parameters")
	}
}
