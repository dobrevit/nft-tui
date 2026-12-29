package ui

import (
	"testing"
	"time"

	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
)

func TestRefreshLoop(t *testing.T) {
	const wait = 10 * time.Second // only if it fails
	for _, tc := range []struct {
		interval time.Duration
		trigger  bool
	}{{time.Millisecond, false}, {time.Hour, true}, {0, true}, {-1, true}} {
		fetched := make(chan struct{}, 1)
		fetch := func() (*model.Ruleset, error) {
			fetched <- struct{}{}
			return &model.Ruleset{}, nil
		}
		// The app doesn't run, so the loop gets no further than this.
		e := NewExplorer(tview.NewApplication(), &model.Ruleset{}, fetch, tc.interval, false, &nft.Committer{}, 0)
		e.StartRefresh()
		if tc.trigger {
			select {
			case <-fetched:
				t.Errorf("interval %v: fetched without being asked", tc.interval)
			case <-time.After(20 * time.Millisecond):
			}
			e.TriggerRefresh()
		}
		select {
		case <-fetched:
		case <-time.After(wait):
			t.Errorf("interval %v: never fetched", tc.interval)
		}
		e.StopRefresh()
	}
}
