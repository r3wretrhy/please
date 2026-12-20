package fs

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHash(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)
	h := NewPathHasher(wd, true, sha1.New, "")
	b1, err1 := h.Hash("src/fs/test_data/test_subfolder1/a.txt", false, false, false)
	b2, err2 := h.Hash("src/fs/test_data/test_subfolder1/a.txt", false, false, false)
	assert.NoError(t, err1)
	assert.NoError(t, err2)
	assert.EqualValues(t, b1, b2)
}

func TestCopyHash(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)
	h := NewPathHasher(wd, true, sha1.New, "")
	b1, err1 := h.Hash("src/fs/test_data/test_subfolder1/a.txt", false, false, false)
	h.CopyHash("src/fs/test_data/test_subfolder1/a.txt", "doesnt_exist.txt")
	b2, err2 := h.Hash("doesnt_exist.txt", false, false, false)
	assert.NoError(t, err1)
	assert.NoError(t, err2)
	assert.EqualValues(t, b1, b2)
}

func TestSetHash(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)
	h := NewPathHasher(wd, true, sha1.New, "")
	b1, err1 := h.Hash("src/fs/test_data/test_subfolder1/a.txt", false, false, false)
	h.SetHash("doesnt_exist.txt", b1)
	b2, err2 := h.Hash("doesnt_exist.txt", false, false, false)
	assert.NoError(t, err1)
	assert.NoError(t, err2)
	assert.EqualValues(t, b1, b2)
}

func TestHashConstructorSHA1(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)
	h := NewPathHasher(wd, true, sha1.New, "")
	b, err := h.Hash("src/fs/test_data/test_subfolder1/a.txt", false, false, false)
	assert.NoError(t, err)
	assert.Equal(t, "da39a3ee5e6b4b0d3255bfef95601890afd80709", hex.EncodeToString(b))
}

func TestHashConstructorSHA256(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)
	h := NewPathHasher(wd, true, sha256.New, "_256")
	b, err := h.Hash("src/fs/test_data/test_subfolder1/a.txt", false, false, false)
	assert.NoError(t, err)
	assert.Equal(t, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", hex.EncodeToString(b))
}

// Same file bytes at different paths must not compare equal. Output directories are
// replaced only when this hash changes, so a move inside the directory has to show up.
func TestHashDirIncludesRelativePaths(t *testing.T) {
	root := t.TempDir()
	moved := filepath.Join(root, "moved")
	other := filepath.Join(root, "other")
	same := filepath.Join(root, "same")
	for _, dir := range []string{
		filepath.Join(moved, "dir1"),
		filepath.Join(other, "dir2"),
		filepath.Join(same, "dir1"),
	} {
		require.NoError(t, os.MkdirAll(dir, 0o755))
	}
	body := []byte("Hello, World!\n")
	require.NoError(t, os.WriteFile(filepath.Join(moved, "dir1", "greeting.txt"), body, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(other, "dir2", "greeting.txt"), body, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(same, "dir1", "greeting.txt"), body, 0o644))

	h := NewPathHasher(".", false, sha1.New, "")
	movedHash, err := h.Hash(moved, true, false, false)
	require.NoError(t, err)
	otherHash, err := h.Hash(other, true, false, false)
	require.NoError(t, err)
	sameHash, err := h.Hash(same, true, false, false)
	require.NoError(t, err)

	assert.NotEqual(t, movedHash, otherHash)
	assert.Equal(t, movedHash, sameHash)
}

func TestHashDirSymlinkTarget(t *testing.T) {
	root := t.TempDir()
	left := filepath.Join(root, "left")
	right := filepath.Join(root, "right")
	require.NoError(t, os.MkdirAll(left, 0o755))
	require.NoError(t, os.MkdirAll(right, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(left, "file.txt"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(right, "file.txt"), []byte("x"), 0o644))
	require.NoError(t, os.Symlink("file.txt", filepath.Join(left, "link")))
	require.NoError(t, os.Symlink("missing", filepath.Join(right, "link")))

	h := NewPathHasher(".", false, sha1.New, "")
	leftHash, err := h.Hash(left, true, false, false)
	require.NoError(t, err)
	rightHash, err := h.Hash(right, true, false, false)
	require.NoError(t, err)
	assert.NotEqual(t, leftHash, rightHash)
}

func TestHashDirEmptySubdirectory(t *testing.T) {
	root := t.TempDir()
	plain := filepath.Join(root, "plain")
	nested := filepath.Join(root, "nested")
	require.NoError(t, os.MkdirAll(plain, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(nested, "empty"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(plain, "file.txt"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(nested, "file.txt"), []byte("x"), 0o644))

	h := NewPathHasher(".", false, sha1.New, "")
	plainHash, err := h.Hash(plain, true, false, false)
	require.NoError(t, err)
	nestedHash, err := h.Hash(nested, true, false, false)
	require.NoError(t, err)
	assert.NotEqual(t, plainHash, nestedHash)
}

func TestHashLastModified(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)
	h := NewPathHasher(wd, true, sha256.New, "_256")
	path := "src/fs/test_data/test_subfolder1/a.txt"
	// Truncate to seconds since some filesystems seem not to support sub-second precision
	modTime := time.Now().UTC().Truncate(time.Second)
	err = os.Chtimes(path, modTime, modTime)
	require.NoError(t, err)

	sha256Hash := sha256.New()
	sha256Hash.Write([]byte(modTime.Format(timeFormat)))
	expected := sha256Hash.Sum(nil)

	b, err := h.Hash("src/fs/test_data/test_subfolder1/a.txt", false, false, true)
	assert.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(expected), hex.EncodeToString(b))
}
