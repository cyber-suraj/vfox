/*
 *
 *    Copyright 2026 Han Li and contributors
 *
 *    Licensed under the Apache License, Version 2.0 (the "License");
 *    you may not use this file except in compliance with the License.
 *    You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *    Unless required by applicable law or agreed to in writing, software
 *    distributed under the License is distributed on an "AS IS" BASIS,
 *    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *    See the License for the specific language governing permissions and
 *    limitations under the License.
 *
 */

package shared

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"io"
	"os"
	"strings"

	"github.com/pterm/pterm"
)

type Checksum struct {
	Value string
	Type  string
}

func (c *Checksum) Verify(path string) bool {
	var digest hash.Hash
	switch c.Type {
	case "sha256":
		digest = sha256.New()
	case "sha512":
		digest = sha512.New()
	case "sha1":
		digest = sha1.New()
	case "md5":
		digest = md5.New()
	case "none":
		// No digest to compute.
	default:
		return false
	}

	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }() // The file is read-only.

	if digest == nil {
		// Keep rejecting missing files and directories, but do not read an
		// entire archive just to skip checksum verification.
		info, err := file.Stat()
		if err != nil || info.IsDir() {
			return false
		}
		pterm.Printf("%s: Checksum is not provided, skip verify...\n", pterm.LightYellow("WARNING"))
		return true
	}
	if _, err := io.Copy(digest, file); err != nil {
		return false
	}

	checksum := hex.EncodeToString(digest.Sum(nil))
	// Hex digits name the same bytes in either case, and a digest is often
	// published in upper case (Get-FileHash on Windows prints it so).
	return strings.EqualFold(checksum, c.Value)
}

var NoneChecksum = &Checksum{
	Value: "",
	Type:  "none",
}
