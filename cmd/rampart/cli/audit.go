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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/peg/rampart/internal/audit"
	"github.com/spf13/cobra"
)

const tailPollInterval = 200 * time.Millisecond

// newAuditCmd is the hidden 'rampart audit' alias kept for scripts written
// before its subcommands moved into 'rampart log'.
func newAuditCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:    "audit",
		Short:  "Old name for 'rampart log'",
		Hidden: true,
	}
	tail := newLogCmd(opts)
	tail.Use = "tail"
	tail.Args = cobra.NoArgs
	tail.RemoveCommand(tail.Commands()...)
	search := newLogCmd(opts)
	search.Use = "search <query>"
	search.Args = cobra.ExactArgs(1)
	search.RemoveCommand(search.Commands()...)
	cmd.AddCommand(tail, search, newLogVerifyCmd())
	return cmd
}

// followAuditDir calls emit for each event appended to the newest audit file
// in auditDir, switching files when a newer one appears, until the command's
// context ends.
func followAuditDir(cmd *cobra.Command, auditDir string, emit func(audit.Event) error) error {
	currentFile, _ := findLatestAuditFile(auditDir)
	var offset int64
	if currentFile != "" {
		size, err := fileSize(currentFile)
		if err != nil {
			return err
		}
		offset = size
	}

	ticker := time.NewTicker(tailPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-cmd.Context().Done():
			return nil
		case <-ticker.C:
			latest, latestErr := findLatestAuditFile(auditDir)
			if latestErr == nil && latest != currentFile {
				currentFile = latest
				offset = 0
			}
			if currentFile == "" {
				continue
			}

			events, newOffset, readErr := readAuditEventsFromOffset(currentFile, offset)
			var malformed *audit.MalformedRecordsError
			if errors.As(readErr, &malformed) {
				fmt.Fprintf(cmd.ErrOrStderr(), "Warning: %v\n", readErr)
			} else if readErr != nil {
				if os.IsNotExist(readErr) {
					continue
				}
				return readErr
			}

			for _, event := range events {
				if err := emit(event); err != nil {
					return fmt.Errorf("log: write follow output: %w", err)
				}
			}
			offset = newOffset
		}
	}
}

func newLogVerifyCmd() *cobra.Command {
	var auditDir string
	var since string

	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify audit hash-chain integrity",
		Long: `Verify the current shared hash chain and legacy native-hook records.

Current Rampart services, MCP adapters, and native hooks write one cross-file
hash chain. Older releases wrote independently hashed audit-hook records;
those legacy records are also checked for modification.

Use --since to skip files before a given date (useful when older files have
a known break in the chain from a previous dev session).

Example:
  rampart log verify --since 2026-03-20`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var sinceDate *time.Time
			files, err := listAuditFiles(auditDir)
			if err != nil {
				return err
			}
			if len(files) == 0 {
				return fmt.Errorf("audit: no .jsonl files found in %s", auditDir)
			}

			// Filter files by --since date if provided. Size-rotated files use
			// YYYY-MM-DD.pN.jsonl names, so compare only the leading date.
			if since != "" {
				parsedSinceDate, parseErr := time.Parse("2006-01-02", since)
				if parseErr != nil {
					return fmt.Errorf("audit: invalid --since date %q: expected YYYY-MM-DD format", since)
				}
				sinceDate = &parsedSinceDate
				filtered := files[:0]
				for _, f := range files {
					fileDate, found := auditDateFromFilename(filepath.Base(f))
					if !found {
						// Can't parse date from filename — include it to be safe.
						filtered = append(filtered, f)
						continue
					}
					if !fileDate.Before(*sinceDate) {
						filtered = append(filtered, f)
					}
				}
				files = filtered
				if len(files) == 0 {
					return fmt.Errorf("audit: no .jsonl files found in %s at or after %s", auditDir, since)
				}
			}

			chainFiles, standaloneFiles := partitionAuditFiles(files)
			chainCount := 0
			var hashesByID map[string]string
			if len(chainFiles) > 0 {
				chainCount, hashesByID, err = verifyAuditChain(chainFiles, since != "")
				if err != nil {
					return err
				}
				if err := verifyAnchorsWithSince(auditDir, hashesByID, since == "", sinceDate); err != nil {
					return err
				}
			}

			standaloneCount, err := verifyStandaloneAuditRecords(standaloneFiles)
			if err != nil {
				return err
			}

			var message string
			switch {
			case len(standaloneFiles) == 0:
				message = fmt.Sprintf("✓ Chain verified: %d events across %d files, no tampering detected\n", chainCount, len(chainFiles))
			case len(chainFiles) == 0:
				message = fmt.Sprintf("✓ Record hashes verified: %d native-hook events across %d files, no modification detected\n", standaloneCount, len(standaloneFiles))
			default:
				message = fmt.Sprintf("✓ Audit verified: %d chained events across %d files and %d native-hook events across %d files, no modification detected\n", chainCount, len(chainFiles), standaloneCount, len(standaloneFiles))
			}
			if _, err := fmt.Fprint(cmd.OutOrStdout(), message); err != nil {
				return fmt.Errorf("audit: write verify output: %w", err)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&auditDir, "audit-dir", "~/.rampart/audit", "Directory containing audit JSONL files")
	cmd.Flags().StringVar(&since, "since", "", "Only verify files from this date forward (YYYY-MM-DD), skipping older files")
	return cmd
}

func auditDateFromFilename(name string) (time.Time, bool) {
	for i := 0; i+len("2006-01-02") <= len(name); i++ {
		candidate := name[i : i+len("2006-01-02")]
		if parsed, err := time.Parse("2006-01-02", candidate); err == nil {
			return parsed, true
		}
	}
	return time.Time{}, false
}

func partitionAuditFiles(files []string) (chainFiles, standaloneFiles []string) {
	for _, file := range files {
		if strings.HasPrefix(filepath.Base(file), "audit-hook-") {
			standaloneFiles = append(standaloneFiles, file)
			continue
		}
		chainFiles = append(chainFiles, file)
	}
	return chainFiles, standaloneFiles
}

func verifyStandaloneAuditRecords(files []string) (int, error) {
	count := 0
	seenIDs := make(map[string]string)
	for _, file := range files {
		if err := scanAuditEvents(file, func(event audit.Event) error {
			if previousFile, exists := seenIDs[event.ID]; exists {
				return fmt.Errorf("audit: duplicate native-hook event ID %s in %s and %s", event.ID, previousFile, filepath.Base(file))
			}
			ok, err := event.VerifyHash()
			if err != nil {
				return fmt.Errorf("audit: verify hash for native-hook event %s in file %s: %w", event.ID, filepath.Base(file), err)
			}
			if !ok {
				return fmt.Errorf("audit: RECORD MODIFIED at native-hook event %s in file %s: hash verification failed", event.ID, filepath.Base(file))
			}
			seenIDs[event.ID] = filepath.Base(file)
			count++
			return nil
		}); err != nil {
			return 0, err
		}
	}
	return count, nil
}

func verifyAuditChain(files []string, allowInitialPrev ...bool) (int, map[string]string, error) {
	partialChain := len(allowInitialPrev) > 0 && allowInitialPrev[0]
	if !partialChain && allManagedChainFiles(files) {
		count, err := audit.VerifyManagedChain(filepath.Dir(files[0]))
		if err != nil {
			return 0, nil, fmt.Errorf("audit: CHAIN BROKEN: %w", err)
		}
		hashesByID, err := collectAuditHashes(files)
		if err != nil {
			return 0, nil, err
		}
		return int(count), hashesByID, nil
	}

	prevHash := ""
	eventCount := 0
	hashesByID := map[string]string{}
	seenIDs := map[string]string{}

	for _, file := range files {
		scanErr := scanAuditEvents(file, func(event audit.Event) error {
			eventCount++
			if eventCount == 1 && event.PrevHash != "" && !partialChain {
				return fmt.Errorf("audit: CHAIN BROKEN at event %s in file %s: first event has non-empty prev_hash", event.ID, filepath.Base(file))
			}
			if eventCount > 1 && event.PrevHash != prevHash {
				return fmt.Errorf("audit: CHAIN BROKEN at event %s in file %s: prev_hash mismatch", event.ID, filepath.Base(file))
			}

			ok, err := event.VerifyHash()
			if err != nil {
				return fmt.Errorf("audit: verify hash for event %s in file %s: %w", event.ID, filepath.Base(file), err)
			}
			if !ok {
				return fmt.Errorf("audit: CHAIN BROKEN at event %s in file %s: hash verification failed", event.ID, filepath.Base(file))
			}

			if previousFile, duplicate := seenIDs[event.ID]; duplicate {
				return fmt.Errorf("audit: duplicate event ID %s in %s and %s", event.ID, previousFile, filepath.Base(file))
			}
			prevHash = event.Hash
			hashesByID[event.ID] = event.Hash
			seenIDs[event.ID] = filepath.Base(file)
			return nil
		})
		if scanErr != nil {
			return 0, nil, scanErr
		}
	}

	return eventCount, hashesByID, nil
}

func allManagedChainFiles(files []string) bool {
	if len(files) == 0 {
		return false
	}
	dir := filepath.Dir(files[0])
	for _, file := range files {
		if filepath.Dir(file) != dir || !audit.IsManagedChainFile(file) {
			return false
		}
	}
	return true
}

func collectAuditHashes(files []string) (map[string]string, error) {
	hashesByID := make(map[string]string)
	seenIDs := make(map[string]string)
	for _, file := range files {
		if err := scanAuditEvents(file, func(event audit.Event) error {
			if previousFile, duplicate := seenIDs[event.ID]; duplicate {
				return fmt.Errorf("audit: duplicate event ID %s in %s and %s", event.ID, previousFile, filepath.Base(file))
			}
			hashesByID[event.ID] = event.Hash
			seenIDs[event.ID] = filepath.Base(file)
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return hashesByID, nil
}

func listAuditFiles(auditDir string) ([]string, error) {
	auditDir, err := expandHome(auditDir)
	if err != nil {
		return nil, fmt.Errorf("audit: expand audit dir: %w", err)
	}
	auditDir = filepath.Clean(auditDir)
	entries, err := os.ReadDir(auditDir)
	if err != nil {
		return nil, fmt.Errorf("audit: read audit dir: %w", err)
	}

	files := make([]string, 0)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".jsonl") {
			continue
		}
		files = append(files, filepath.Join(auditDir, entry.Name()))
	}
	audit.SortAuditFiles(files)
	return files, nil
}

func findLatestAuditFile(auditDir string) (string, error) {
	files, err := listAuditFiles(auditDir)
	if err != nil {
		return "", err
	}
	if len(files) == 0 {
		return "", fmt.Errorf("audit: no .jsonl files found in %s", auditDir)
	}
	files = preferManagedAuditFiles(files)
	return files[len(files)-1], nil
}

// preferManagedAuditFiles preserves legacy-only behavior but prevents frozen
// audit-hook files from shadowing the unified chain after an upgrade.
func preferManagedAuditFiles(files []string) []string {
	managed := make([]string, 0, len(files))
	for _, file := range files {
		if audit.IsManagedChainFile(file) {
			managed = append(managed, file)
		}
	}
	if len(managed) > 0 {
		return managed
	}
	return files
}
