package cplanefile

import (
	"os"
	"path/filepath"
	"sort"
)

// prevStore is the cplane_file store of the control plane before the content-addressed
// layout (main at 1be5266, service/cplanefile/handlers.go): NewStore, Path, Read, and
// the file operations of Upload, List and Delete, copied with the receivers renamed and
// the RPC wrapping (and Delete's InUse check) left out. It stands for a control plane
// rolled back to that binary, which reads and writes the flat directory as its store.
type prevStore struct {
	dir string
}

func newPrevStore(dir string) (*prevStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &prevStore{dir: dir}, nil
}

func (s *prevStore) Path(name string) string { return filepath.Join(s.dir, filepath.Base(name)) }

func (s *prevStore) Read(name string) ([]byte, error) { return os.ReadFile(s.Path(name)) }

func (s *prevStore) Upload(fileName string, content []byte) error {
	name := filepath.Base(fileName)
	return os.WriteFile(s.Path(name), content, 0o644)
}

func (s *prevStore) List() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	files := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	return files, nil
}

func (s *prevStore) Delete(fileName string) error {
	name := filepath.Base(fileName)
	if err := os.Remove(s.Path(name)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
