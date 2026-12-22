// Copyright 2026 Han Li and contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package shared

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestChecksumVerifyIgnoresHexCase(t *testing.T) {
	content := []byte("sdk archive content\n")
	path := filepath.Join(t.TempDir(), "sdk.tar.gz")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	sha256Sum := sha256.Sum256(content)
	sha512Sum := sha512.Sum512(content)
	sha1Sum := sha1.Sum(content)
	md5Sum := md5.Sum(content)
	digests := map[string]string{
		"sha256": hex.EncodeToString(sha256Sum[:]),
		"sha512": hex.EncodeToString(sha512Sum[:]),
		"sha1":   hex.EncodeToString(sha1Sum[:]),
		"md5":    hex.EncodeToString(md5Sum[:]),
	}
	for typ, digest := range digests {
		// Get-FileHash on Windows, and some vendors, print the
		// digest in upper case; it names the same bytes.
		for _, value := range []string{digest, strings.ToUpper(digest), strings.ToUpper(digest[:8]) + digest[8:]} {
			c := &Checksum{Type: typ, Value: value}
			if !c.Verify(path) {
				t.Errorf("%s %s: Verify = false, want true", typ, value)
			}
		}
		// A different digest still fails, in either case.
		first := "0"
		if digest[0] == '0' {
			first = "1"
		}
		other := first + digest[1:]
		for _, value := range []string{other, strings.ToUpper(other), "", digest + "0"} {
			c := &Checksum{Type: typ, Value: value}
			if c.Verify(path) {
				t.Errorf("%s %s: Verify = true, want false", typ, value)
			}
		}
	}
}

func TestChecksumVerifyArchiveMemory(t *testing.T) {
	const size = 16 * 1024 * 1024
	path := filepath.Join(t.TempDir(), "large-sdk.tar.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	h := sha256.New()
	zeros := make([]byte, 32*1024)
	for i := 0; i < size/len(zeros); i++ {
		_, _ = h.Write(zeros)
	}
	for _, c := range []Checksum{
		{Type: "sha256", Value: hex.EncodeToString(h.Sum(nil))},
		{Type: "none"},
	} {
		t.Run(c.Type, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			ok := c.Verify(path)
			runtime.ReadMemStats(&after)
			if !ok {
				t.Fatal("Verify = false, want true")
			}
			// Generous allowance for incidental allocations, but far below
			// the archive size. The old os.ReadFile needs at least size bytes.
			allocated := after.TotalAlloc - before.TotalAlloc
			t.Logf("Verify allocated %d bytes for a %d-byte archive", allocated, size)
			if allocated > 4*1024*1024 {
				t.Errorf("Verify allocated %d bytes for a %d-byte archive; want <= 4 MiB", allocated, size)
			}
		})
	}
}

func TestChecksumVerifyInvalidFile(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []Checksum{
		{Type: "sha256", Value: "0000"},
		{Type: "none"},
		{Type: "unsupported"},
	} {
		for _, path := range []string{filepath.Join(dir, "missing"), dir} {
			if c.Verify(path) {
				t.Errorf("%s: Verify(%q) = true for invalid file", c.Type, path)
			}
		}
	}
}
