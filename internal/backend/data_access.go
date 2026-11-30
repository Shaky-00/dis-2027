package backend

import (
	"context"
	"slices"
	"time"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/han-ry19/DIS-reconstruct/internal/resource"
)

type releaseStore interface {
	CommitRelease(func(*domain.State) (domain.Result, error), func() error) error
}

func (d Development) DataAccessEnabled() bool {
	_, ok := d.Store.(releaseStore)
	return ok && d.ResourceContent != nil && d.DirectPolicy != nil && d.ResourceChangesEnabled()
}

func (d Development) ReleaseData(ctx context.Context, r domain.Request, write func(domain.DataReleaseRecord, []byte)) error {
	if !d.DataAccessEnabled() {
		return domain.ErrDirectUnavailable
	}
	state, err := d.Store.View()
	if err != nil {
		return err
	}
	if _, err := domain.AuthorizeDataAccess(state, r, time.Now()); err != nil {
		return err
	}
	raw, err := d.ResourceContent.ReadObject(ctx, r.Parameters.DataAccess.DataDOI)
	if err != nil {
		return err
	}

	var committed *domain.State
	var content []byte
	var fields []string
	var receipt domain.DataReleaseRecord
	return d.Store.(releaseStore).CommitRelease(func(next *domain.State) (domain.Result, error) {
		now := time.Now()
		var err error
		fields, err = domain.AuthorizeDataAccess(*next, r, now)
		if err != nil {
			return domain.Result{}, err
		}
		content, err = resource.ProjectJSON(raw, fields)
		if err != nil {
			return domain.Result{}, err
		}
		result, record, err := domain.RecordDataRelease(next, r, now, d.DirectPolicy, fields, content)
		committed, receipt = next, record
		return result, err
	}, func() error {
		// The lock remains held across persistence and write. Recheck time-based
		// conditions after the disk sync as well.
		currentFields, err := domain.AuthorizeDataAccess(*committed, r, time.Now())
		if err != nil {
			return err
		}
		if !slices.Equal(currentFields, fields) {
			return domain.ErrDirectUnavailable
		}
		write(receipt, content)
		return nil
	})
}
