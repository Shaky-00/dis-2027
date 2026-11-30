package backend

import (
	"crypto/rand"
	"time"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

var searchCursorKey = func() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil
	}
	return key
}()

func (d Development) SearchRange() string {
	if d.ResourceChangesEnabled() && searchCursorKey != nil {
		return d.ResourcePolicy.DataZone
	}
	return ""
}

func (d Development) DiscoverResources(r domain.Request) (domain.ResourceSearchResult, error) {
	scope := d.SearchRange()
	if scope == "" {
		return domain.ResourceSearchResult{}, domain.ErrDirectUnavailable
	}
	state, err := d.Store.View()
	if err != nil {
		return domain.ResourceSearchResult{}, err
	}
	return domain.DiscoverResources(state, r, time.Now().Unix(), scope, searchCursorKey)
}
