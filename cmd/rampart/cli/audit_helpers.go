// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/peg/rampart/internal/audit"
)

const (
	colorGreen = "\033[32m"
	colorRed   = "\033[1;31m"
	colorYel   = "\033[33m"
	colorReset = "\033[0m"
)

func readAllAuditEvents(auditDir string) ([]audit.Event, error) {
	files, err := listAuditFiles(auditDir)
	if err != nil {
		return nil, err
	}

	events := make([]audit.Event, 0)
	for _, file := range files {
		fileEvents, readErr := readAuditEvents(file)
		if readErr != nil {
			return nil, readErr
		}
		events = append(events, fileEvents...)
	}
	return events, nil
}

func readAuditEvents(file string) ([]audit.Event, error) {
	events := make([]audit.Event, 0)
	if err := scanAuditEvents(file, func(event audit.Event) error {
		events = append(events, event)
		return nil
	}); err != nil {
		return nil, err
	}
	return events, nil
}

func scanAuditEvents(file string, onEvent func(audit.Event) error) error {
	handle, err := os.Open(file)
	if err != nil {
		return fmt.Errorf("audit: open file %s: %w", filepath.Base(file), err)
	}
	defer handle.Close()

	scanner := bufio.NewScanner(handle)
	// Keep CLI audit readers aligned with the writer/recovery record-size
	// contract. The default Scanner limit is only 64 KiB, while valid Rampart
	// audit events may be larger than that.
	scanner.Buffer(make([]byte, 64*1024), audit.MaxRecordBytes+2)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		if len(scanner.Bytes()) > audit.MaxRecordBytes {
			return fmt.Errorf("audit: record in %s line %d exceeds %d-byte limit", filepath.Base(file), lineNum, audit.MaxRecordBytes)
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var event audit.Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return fmt.Errorf("audit: parse event in %s line %d: %w", filepath.Base(file), lineNum, err)
		}
		if event.ID == "" {
			continue
		}
		if err := onEvent(event); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("audit: scan file %s: %w", filepath.Base(file), err)
	}
	return nil
}

func readAuditEventsFromOffset(file string, offset int64) ([]audit.Event, int64, error) {
	return audit.ReadEventsFromOffset(file, offset)
}

func fileSize(file string) (int64, error) {
	info, err := os.Stat(file)
	if err != nil {
		return 0, fmt.Errorf("audit: stat file %s: %w", filepath.Base(file), err)
	}
	return info.Size(), nil
}

func extractPrimaryRequestValue(request map[string]any) string {
	if request == nil {
		return ""
	}
	if command, ok := request["command"].(string); ok {
		return command
	}
	if path, ok := request["path"].(string); ok {
		return path
	}
	for _, value := range request {
		if str, ok := value.(string); ok {
			return str
		}
	}
	return ""
}

func eventMatchesQuery(event audit.Event, query string) bool {
	if query == "" {
		return true
	}

	candidates := []string{
		event.Tool,
		event.Agent,
		event.Decision.Message,
		extractPrimaryRequestValue(event.Request),
	}

	for _, value := range candidates {
		if strings.Contains(strings.ToLower(value), query) {
			return true
		}
	}

	for _, value := range event.Request {
		if str, ok := value.(string); ok {
			if strings.Contains(strings.ToLower(str), query) {
				return true
			}
		}
	}

	return false
}

func verifyAnchorsWithSince(auditDir string, hashesByID map[string]string, strict bool, sinceDate *time.Time) error {
	anchors, err := listAnchorFiles(auditDir)
	if err != nil {
		return err
	}

	for _, anchorFile := range anchors {
		data, err := os.ReadFile(anchorFile)
		if err != nil {
			return fmt.Errorf("audit: read anchor file %s: %w", filepath.Base(anchorFile), err)
		}

		var anchor audit.ChainAnchor
		if err := json.Unmarshal(data, &anchor); err != nil {
			return fmt.Errorf("audit: parse anchor file %s: %w", filepath.Base(anchorFile), err)
		}
		if anchor.EventID == "" {
			continue
		}

		hash, ok := hashesByID[anchor.EventID]
		if !ok {
			if !strict && sinceDate != nil && anchorBeforeSince(anchor, *sinceDate) {
				continue
			}
			return fmt.Errorf("audit: CHAIN BROKEN at event %s in file %s: anchor event not found", anchor.EventID, filepath.Base(anchorFile))
		}
		if hash != anchor.Hash {
			return fmt.Errorf("audit: CHAIN BROKEN at event %s in file %s: anchor hash mismatch", anchor.EventID, filepath.Base(anchorFile))
		}
	}
	return nil
}

func anchorBeforeSince(anchor audit.ChainAnchor, sinceDate time.Time) bool {
	if !anchor.Timestamp.IsZero() {
		return anchor.Timestamp.Before(sinceDate)
	}
	if anchor.File == "" {
		return false
	}
	base := filepath.Base(anchor.File)
	datePart := strings.TrimSuffix(base, ".jsonl")
	if len(datePart) >= len("2006-01-02") {
		datePart = datePart[:len("2006-01-02")]
	}
	fileDate, err := time.Parse("2006-01-02", datePart)
	if err != nil {
		return false
	}
	return fileDate.Before(sinceDate)
}

func listAnchorFiles(auditDir string) ([]string, error) {
	auditDir, err := expandHome(auditDir)
	if err != nil {
		return nil, fmt.Errorf("audit: expand audit dir: %w", err)
	}
	auditDir = filepath.Clean(auditDir)
	entries, err := os.ReadDir(auditDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("audit: read audit dir for anchors: %w", err)
	}

	files := make([]string, 0)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == "audit-anchor.json" || strings.HasSuffix(name, ".anchor.json") {
			files = append(files, filepath.Join(auditDir, name))
		}
	}
	sort.Strings(files)
	return files, nil
}
