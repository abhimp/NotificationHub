package hub

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
)

// versionedAssets are referenced from index.html with ?v=<content hash>.
var versionedAssets = []string{"/app.js", "/style.css", "/sw.js"}

type assetVersions struct {
	index []byte            // index.html with versioned asset URLs
	hash  map[string]string // asset path -> content hash
}

func newAssetVersions(static fs.FS) *assetVersions {
	a := &assetVersions{hash: map[string]string{}}
	index, _ := fs.ReadFile(static, "index.html")
	for _, p := range versionedAssets {
		b, err := fs.ReadFile(static, p[1:])
		if err != nil {
			continue
		}
		sum := sha256.Sum256(b)
		h := hex.EncodeToString(sum[:])[:12]
		a.hash[p] = h
		// Only quoted references, e.g. href="/style.css" or content="/sw.js".
		index = bytes.ReplaceAll(index, []byte(`"`+p+`"`), []byte(`"`+p+`?v=`+h+`"`))
	}
	a.index = index
	return a
}

// current reports whether path?v=v names the current content of an asset.
func (a *assetVersions) current(path, v string) bool {
	h, ok := a.hash[path]
	return ok && v != "" && v == h
}
