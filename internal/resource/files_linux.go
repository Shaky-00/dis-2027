package resource

import (
	"context"
	"errors"
	"io"
	"os"
	"syscall"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

type LocalFiles struct {
	root *os.File
}

func OpenLocalFiles(directory string) (*LocalFiles, error) {
	root, err := os.Open(directory)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat()
	if err != nil || !info.IsDir() {
		root.Close()
		return nil, errors.New("resource directory must be a directory")
	}
	return &LocalFiles{root: root}, nil
}

func (f *LocalFiles) Close() error { return f.root.Close() }

// ReadObject only opens regular, non-symlink files directly under the configured directory.
func (f *LocalFiles) ReadObject(_ context.Context, doi string) ([]byte, error) {
	if !domain.ValidResourceDOI(doi) {
		return nil, domain.ErrInvalid
	}
	fd, err := syscall.Openat(int(f.root.Fd()), doi+".json", syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, domain.ErrDeliveryDenied
	}
	if err != nil {
		return nil, domain.ErrDirectUnavailable
	}
	file := os.NewFile(uintptr(fd), doi)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, domain.ErrDirectUnavailable
	}
	if !info.Mode().IsRegular() || info.Size() > maxObjectBytes {
		return nil, domain.ErrDeliveryDenied
	}
	data, err := io.ReadAll(io.LimitReader(file, maxObjectBytes+1))
	if err != nil {
		return nil, domain.ErrDirectUnavailable
	}
	if len(data) > maxObjectBytes {
		return nil, domain.ErrDeliveryDenied
	}
	return data, nil
}
