// Copyright 2026 Google LLC
//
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

package hands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

const (
	defaultFirestoreBaseURL       = "https://firestore.googleapis.com/v1"
	firestoreFullListPageSize     = 8        // 8 * 512 KiB max file = 4 MiB raw, safely under 16 MiB list cap even with JSON escaping
	firestoreOwnerListPageSize    = 300      // owner-only mask returns tiny metadata docs
	firestoreMaxListPages         = 80       // covers up to 640 docs at full pageSize=8 (> MaxAllowedWorkspacePersistFiles=500)
	firestoreMaxCommitWrites      = 500      // Firestore REST v1 documents:commit max writes per RPC
	maxFlushScreenWorkers         = 6        // bounded concurrency for Model Armor workspace file screening
	firestoreMaxDocResp           = 2 << 20  // 2 MiB cap for single document and commit responses
	firestoreMaxListResp          = 16 << 20 // 16 MiB cap for paginated list responses
	maxFirestoreAPIErrorBodyBytes = 1024
	binarySniffPrefixBytes        = 8192
)

// FirestoreStoreConfig configures FirestoreWorkspaceStore (ADR-0026).
type FirestoreStoreConfig struct {
	ProjectID  string
	Database   string
	Collection string
	BaseURL    string
	// TTL controls the expireAt timestamp written on persisted documents.
	// Set to 0 to disable expireAt (documents will not carry a TTL field).
	TTL          time.Duration
	MaxFileBytes int64
	MaxFiles     int
	HTTPClient   *http.Client
	Tokens       gcpauth.TokenProvider
	Logger       *slog.Logger
	Now          func() time.Time
}

// FirestoreWorkspaceStore implements WorkspaceStore directly over the Cloud
// Firestore REST API v1 using stdlib net/http and internal/gcpauth.
type FirestoreWorkspaceStore struct {
	projectID    string
	database     string
	collection   string
	baseURL      string
	ttl          time.Duration
	maxFileBytes int64
	maxFiles     int
	httpClient   *http.Client
	tokens       gcpauth.TokenProvider
	logger       *slog.Logger
	now          func() time.Time
}

// NewFirestoreWorkspaceStore validates cfg and constructs a Firestore REST
// WorkspaceStore.
func NewFirestoreWorkspaceStore(cfg FirestoreStoreConfig) (*FirestoreWorkspaceStore, error) {
	project := strings.TrimSpace(cfg.ProjectID)
	if project == "" || strings.ContainsAny(project, "/\\?# \t\r\n") {
		return nil, fmt.Errorf("firestore workspace store: valid project_id is required")
	}
	database := strings.TrimSpace(cfg.Database)
	if database == "" {
		database = "(default)"
	}
	if database == "." || database == ".." || strings.ContainsAny(database, "/\\?# \t\r\n") {
		return nil, fmt.Errorf("firestore workspace store: invalid database %q", database)
	}
	collection := strings.TrimSpace(cfg.Collection)
	if collection == "" {
		collection = "workspaces"
	}
	if collection == "." || collection == ".." || strings.ContainsAny(collection, "/\\?# \t\r\n") {
		return nil, fmt.Errorf("firestore workspace store: invalid collection %q", collection)
	}
	if cfg.TTL < 0 {
		return nil, fmt.Errorf("firestore workspace store: ttl must be non-negative")
	}
	maxFileBytes := cfg.MaxFileBytes
	if maxFileBytes <= 0 {
		maxFileBytes = DefaultWorkspacePersistMaxFileBytes
	}
	if maxFileBytes > MaxAllowedWorkspacePersistFileBytes {
		return nil, fmt.Errorf("firestore workspace store: max_file_bytes %d exceeds %d", maxFileBytes, MaxAllowedWorkspacePersistFileBytes)
	}
	maxFiles := cfg.MaxFiles
	if maxFiles <= 0 {
		maxFiles = DefaultWorkspacePersistMaxFiles
	}
	if maxFiles > MaxAllowedWorkspacePersistFiles {
		return nil, fmt.Errorf("firestore workspace store: max_files %d exceeds %d", maxFiles, MaxAllowedWorkspacePersistFiles)
	}

	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = defaultFirestoreBaseURL
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	tokens := cfg.Tokens
	if tokens == nil {
		tokens = gcpauth.NewADCTokenProvider()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &FirestoreWorkspaceStore{
		projectID:    project,
		database:     database,
		collection:   collection,
		baseURL:      baseURL,
		ttl:          cfg.TTL,
		maxFileBytes: maxFileBytes,
		maxFiles:     maxFiles,
		httpClient:   httpClient,
		tokens:       tokens,
		logger:       logger,
		now:          nowFn,
	}, nil
}

// Enabled reports true for an active FirestoreWorkspaceStore.
func (*FirestoreWorkspaceStore) Enabled() bool { return true }

// Hydrate loads persisted UTF-8 text files for sessionID owned by ownerSubject
// into sessionDir after validating tenant ownership, path confinement, UTF-8
// validity, and size/count caps.
func (s *FirestoreWorkspaceStore) Hydrate(ctx context.Context, sessionID, ownerSubject, sessionDir string) (WorkspaceSnapshot, error) {
	if err := ValidateSessionID(sessionID); err != nil {
		return WorkspaceSnapshot{}, err
	}
	realDir, err := filepath.EvalSymlinks(sessionDir)
	if err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("resolve session dir for hydrate: %w", err)
	}

	owner := strings.TrimSpace(ownerSubject)
	docs, err := s.listFileDocuments(ctx, sessionID, false, true, "")
	if err != nil {
		return WorkspaceSnapshot{}, err
	}

	type validatedFile struct {
		relPath string
		content []byte
		sha256  string
	}
	now := s.now()
	files := make([]validatedFile, 0, len(docs))
	seenPaths := make(map[string]struct{}, len(docs))
	versions := make(map[string]string, len(docs))
	for _, doc := range docs {
		docOwner, hasOwner := docOwnerFromFields(doc.Fields)
		if !hasOwner || docOwner != owner {
			return WorkspaceSnapshot{}, fmt.Errorf("hydrate session %q: %w", sessionID, ErrWorkspaceTenantMismatch)
		}
		// Record updateTime before skipping expired docs so a later Flush that
		// writes the same path before Firestore TTL GC satisfies preconditions.
		if doc.Name != "" && doc.UpdateTime != "" {
			versions[doc.Name] = doc.UpdateTime
		}
		expired, expErr := isDocumentExpired(doc.Fields, now)
		if expErr != nil {
			return WorkspaceSnapshot{}, fmt.Errorf("hydrate session %q document %q: %w", sessionID, doc.Name, expErr)
		}
		if expired {
			continue
		}
		rawPath := strings.TrimSpace(stringField(doc.Fields, "path"))
		if rawPath == "" {
			return WorkspaceSnapshot{}, fmt.Errorf("hydrate session %q: document %q missing path", sessionID, doc.Name)
		}
		cleanRel := filepath.ToSlash(filepath.Clean(rawPath))
		if isAgentsPath(cleanRel) {
			return WorkspaceSnapshot{}, fmt.Errorf("hydrate session %q: %w: .agents path %q not allowed", sessionID, ErrPathEscape, rawPath)
		}
		if _, err := ResolvePath(realDir, rawPath); err != nil {
			return WorkspaceSnapshot{}, fmt.Errorf("hydrate session %q path %q: %w", sessionID, rawPath, err)
		}
		if _, dup := seenPaths[cleanRel]; dup {
			return WorkspaceSnapshot{}, fmt.Errorf("hydrate session %q: duplicate persisted path %q", sessionID, cleanRel)
		}
		seenPaths[cleanRel] = struct{}{}

		contentStr, hasContent := stringFieldOK(doc.Fields, "content")
		if !hasContent {
			return WorkspaceSnapshot{}, fmt.Errorf("hydrate session %q: document %q missing content", sessionID, doc.Name)
		}
		data := []byte(contentStr)
		if int64(len(data)) > s.maxFileBytes {
			return WorkspaceSnapshot{}, fmt.Errorf("hydrate session %q file %q (%d bytes > %d): %w", sessionID, cleanRel, len(data), s.maxFileBytes, ErrWorkspaceFileTooLarge)
		}
		if !isValidUTF8Text(data) {
			return WorkspaceSnapshot{}, fmt.Errorf("hydrate session %q file %q: invalid non-UTF-8 content", sessionID, cleanRel)
		}
		actualSHA := sha256Hex(data)
		if storedSHA := strings.TrimSpace(stringField(doc.Fields, "sha256")); storedSHA != "" && storedSHA != actualSHA {
			return WorkspaceSnapshot{}, fmt.Errorf("hydrate session %q file %q: sha256 mismatch", sessionID, cleanRel)
		}
		files = append(files, validatedFile{
			relPath: cleanRel,
			content: data,
			sha256:  actualSHA,
		})
	}

	snapFiles := make(map[string]string, len(files))
	if len(files) > 0 {
		rfs, err := os.OpenRoot(realDir)
		if err != nil {
			return WorkspaceSnapshot{}, fmt.Errorf("open workspace root for hydrate: %w", err)
		}
		defer func() { _ = rfs.Close() }()

		for _, f := range files {
			if !localFileMatchesSHA(rfs, f.relPath, f.sha256, int64(len(f.content))) {
				if err := writeWorkspaceFileInRoot(rfs, f.relPath, f.content); err != nil {
					return WorkspaceSnapshot{}, fmt.Errorf("hydrate session %q write %q: %w", sessionID, f.relPath, err)
				}
			}
			snapFiles[f.relPath] = f.sha256
		}
	}
	return WorkspaceSnapshot{
		OwnerSubject: owner,
		Hydrated:     true,
		Files:        snapFiles,
		Versions:     versions,
	}, nil
}

// HydrateFile fetches and hydrates a single persisted UTF-8 text file directly
// by its deterministic document ID on local cache miss, avoiding a full
// collection list. Returns (false, nil) if the document does not exist.
func (s *FirestoreWorkspaceStore) HydrateFile(ctx context.Context, sessionID, ownerSubject, sessionDir, relPath string) (bool, error) {
	if err := ValidateSessionID(sessionID); err != nil {
		return false, err
	}
	realDir, err := filepath.EvalSymlinks(sessionDir)
	if err != nil {
		return false, fmt.Errorf("resolve session dir for hydrate file: %w", err)
	}
	cleanRel := filepath.ToSlash(filepath.Clean(relPath))
	if isAgentsPath(cleanRel) {
		return false, fmt.Errorf("hydrate session %q file %q: %w", sessionID, relPath, ErrPathEscape)
	}
	if _, err := ResolvePath(realDir, cleanRel); err != nil {
		return false, fmt.Errorf("hydrate session %q file %q: %w", sessionID, relPath, err)
	}

	raw, err := s.doJSON(ctx, http.MethodGet, s.fileDocURL(sessionID, fileDocID(cleanRel)), nil, firestoreMaxDocResp)
	if err != nil {
		var ae *firestoreAPIError
		if errors.As(err, &ae) && ae.status == http.StatusNotFound {
			return false, nil
		}
		return false, fmt.Errorf("firestore get workspace file %q: %w", cleanRel, err)
	}
	var doc fsDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, fmt.Errorf("decode firestore workspace file %q: %w", cleanRel, err)
	}

	owner := strings.TrimSpace(ownerSubject)
	docOwner, hasOwner := docOwnerFromFields(doc.Fields)
	if !hasOwner || docOwner != owner {
		return false, fmt.Errorf("hydrate session %q file %q: %w", sessionID, cleanRel, ErrWorkspaceTenantMismatch)
	}
	expired, expErr := isDocumentExpired(doc.Fields, s.now())
	if expErr != nil {
		return false, fmt.Errorf("hydrate session %q file %q: %w", sessionID, cleanRel, expErr)
	}
	if expired {
		return false, nil
	}
	rawPath := strings.TrimSpace(stringField(doc.Fields, "path"))
	if rawPath == "" || filepath.ToSlash(filepath.Clean(rawPath)) != cleanRel {
		return false, fmt.Errorf("hydrate session %q file %q: path mismatch %q", sessionID, cleanRel, rawPath)
	}
	contentStr, hasContent := stringFieldOK(doc.Fields, "content")
	if !hasContent {
		return false, fmt.Errorf("hydrate session %q file %q: missing content", sessionID, cleanRel)
	}
	data := []byte(contentStr)
	if int64(len(data)) > s.maxFileBytes {
		return false, fmt.Errorf("hydrate session %q file %q (%d bytes > %d): %w", sessionID, cleanRel, len(data), s.maxFileBytes, ErrWorkspaceFileTooLarge)
	}
	if !isValidUTF8Text(data) {
		return false, fmt.Errorf("hydrate session %q file %q: invalid non-UTF-8 content", sessionID, cleanRel)
	}
	actualSHA := sha256Hex(data)
	if storedSHA := strings.TrimSpace(stringField(doc.Fields, "sha256")); storedSHA != "" && storedSHA != actualSHA {
		return false, fmt.Errorf("hydrate session %q file %q: sha256 mismatch", sessionID, cleanRel)
	}

	rfs, err := os.OpenRoot(realDir)
	if err != nil {
		return false, fmt.Errorf("open workspace root for hydrate file: %w", err)
	}
	defer func() { _ = rfs.Close() }()

	if !localFileMatchesSHA(rfs, cleanRel, actualSHA, int64(len(data))) {
		if err := writeWorkspaceFileInRoot(rfs, cleanRel, data); err != nil {
			return false, fmt.Errorf("hydrate session %q write %q: %w", sessionID, cleanRel, err)
		}
	}
	return true, nil
}

type dirtyWorkspaceFile struct {
	relPath string
	content string
	sha256  string
	size    int64
}

type localWorkspaceScan struct {
	currentFiles     map[string]string
	toWrite          []dirtyWorkspaceFile
	toDelete         []string
	unchanged        int
	skippedBinary    int
	skippedSymlinks  int
	skippedOversized int
}

// Flush scans sessionDir, screens created/modified UTF-8 text files via
// screener (with bounded concurrency), and commits dirty deletions and writes
// inside Firestore read-write transactions that verify tenant ownership, file
// count caps, and per-document preconditions against baseline.Versions.
func (s *FirestoreWorkspaceStore) Flush(
	ctx context.Context,
	sessionID, ownerSubject, sessionDir string,
	baseline WorkspaceSnapshot,
	screener ContentScreener,
) (FlushResult, error) {
	if err := ValidateSessionID(sessionID); err != nil {
		return FlushResult{}, err
	}
	owner := strings.TrimSpace(ownerSubject)
	if baseline.Hydrated && strings.TrimSpace(baseline.OwnerSubject) != owner {
		return FlushResult{}, fmt.Errorf("flush session %q: %w", sessionID, ErrWorkspaceTenantMismatch)
	}

	scan, err := s.scanLocalWorkspace(ctx, sessionID, sessionDir, baseline)
	if err != nil {
		return FlushResult{}, err
	}

	nextVersions := make(map[string]string, len(baseline.Versions)+len(scan.toWrite))
	for k, v := range baseline.Versions {
		nextVersions[k] = v
	}
	res := FlushResult{
		Snapshot: WorkspaceSnapshot{
			OwnerSubject: owner,
			Hydrated:     true,
			Files:        scan.currentFiles,
			Versions:     nextVersions,
		},
		Unchanged:        scan.unchanged,
		SkippedBinary:    scan.skippedBinary,
		SkippedSymlinks:  scan.skippedSymlinks,
		SkippedOversized: scan.skippedOversized,
	}
	if len(scan.toWrite) == 0 && len(scan.toDelete) == 0 {
		return res, nil
	}

	// Screen every created/modified file before opening a Firestore transaction.
	if screener != nil && len(scan.toWrite) > 0 {
		if err := screenDirtyFiles(ctx, sessionID, scan.toWrite, screener); err != nil {
			return FlushResult{}, err
		}
	}

	now := s.now().UTC()
	pending := make([]pendingFlushWrite, 0, len(scan.toDelete)+len(scan.toWrite))
	for _, relPath := range scan.toDelete {
		docName := s.fileDocResource(sessionID, fileDocID(relPath))
		pending = append(pending, pendingFlushWrite{
			docName: docName,
			isDel:   true,
			write: fsWrite{
				Delete:          docName,
				CurrentDocument: preconditionForDelete(docName, baseline),
			},
		})
	}
	for _, item := range scan.toWrite {
		doc := s.buildFileDocument(sessionID, owner, item, now)
		pending = append(pending, pendingFlushWrite{
			docName: doc.Name,
			write: fsWrite{
				Update:          &doc,
				CurrentDocument: preconditionForWrite(doc.Name, item.relPath, baseline),
			},
		})
	}

	// Firestore REST v1 documents:commit caps a single transaction at 500 writes.
	// Deletions are ordered first so normal flushes (<= 500 writes) execute as a
	// single atomic transaction, and rare 501..1000-write replacements commit
	// deletions before updates with per-document preconditions on every chunk.
	for start := 0; start < len(pending); start += firestoreMaxCommitWrites {
		end := min(start+firestoreMaxCommitWrites, len(pending))
		if err := s.commitFlushChunk(ctx, sessionID, owner, pending[start:end], nextVersions); err != nil {
			return FlushResult{}, err
		}
	}
	res.Written = len(scan.toWrite)
	res.Deleted = len(scan.toDelete)
	return res, nil
}

type pendingFlushWrite struct {
	docName string
	isDel   bool
	write   fsWrite
}

func preconditionForDelete(docName string, baseline WorkspaceSnapshot) *fsPrecondition {
	if ver := strings.TrimSpace(baseline.Versions[docName]); ver != "" {
		return &fsPrecondition{UpdateTime: ver}
	}
	exists := true
	return &fsPrecondition{Exists: &exists}
}

func preconditionForWrite(docName, relPath string, baseline WorkspaceSnapshot) *fsPrecondition {
	if ver := strings.TrimSpace(baseline.Versions[docName]); ver != "" {
		return &fsPrecondition{UpdateTime: ver}
	}
	if _, existed := baseline.Files[relPath]; existed {
		exists := true
		return &fsPrecondition{Exists: &exists}
	}
	exists := false
	return &fsPrecondition{Exists: &exists}
}

func (s *FirestoreWorkspaceStore) commitFlushChunk(
	ctx context.Context,
	sessionID, owner string,
	chunk []pendingFlushWrite,
	nextVersions map[string]string,
) error {
	tx, err := s.beginTransaction(ctx)
	if err != nil {
		return fmt.Errorf("flush session %q begin transaction: %w", sessionID, err)
	}
	commitAttempted := false
	defer func() {
		if !commitAttempted && tx != "" {
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = s.rollbackTransaction(rbCtx, tx)
		}
	}()

	remoteDocs, err := s.verifyRemoteOwnershipInTx(ctx, sessionID, owner, tx)
	if err != nil {
		return err
	}
	projected := make(map[string]struct{}, len(remoteDocs)+len(chunk))
	for name := range remoteDocs {
		projected[name] = struct{}{}
	}
	writes := make([]fsWrite, len(chunk))
	for i, pw := range chunk {
		writes[i] = pw.write
		if pw.isDel {
			delete(projected, pw.docName)
		} else {
			projected[pw.docName] = struct{}{}
		}
	}
	if len(projected) > s.maxFiles {
		return fmt.Errorf("flush session %q exceeds %d files: %w", sessionID, s.maxFiles, ErrWorkspaceFileCountExceeded)
	}

	commitAttempted = true
	commitResp, err := s.commitTransaction(ctx, tx, writes)
	if err != nil {
		if isFirestoreConflict(err) {
			return fmt.Errorf("flush session %q commit: %w: %v", sessionID, ErrWorkspaceConflict, err)
		}
		return fmt.Errorf("flush session %q commit: %w", sessionID, err)
	}
	for i, pw := range chunk {
		if pw.isDel {
			delete(nextVersions, pw.docName)
			continue
		}
		var ut string
		if i < len(commitResp.WriteResults) {
			ut = strings.TrimSpace(commitResp.WriteResults[i].UpdateTime)
		}
		if ut == "" {
			ut = strings.TrimSpace(commitResp.CommitTime)
		}
		if ut != "" {
			nextVersions[pw.docName] = ut
		}
	}
	return nil
}

// Delete removes all persisted workspace file documents for sessionID after
// verifying every document belongs to ownerSubject.
func (s *FirestoreWorkspaceStore) Delete(ctx context.Context, sessionID, ownerSubject string) error {
	if err := ValidateSessionID(sessionID); err != nil {
		return err
	}
	owner := strings.TrimSpace(ownerSubject)
	docs, err := s.listFileDocuments(ctx, sessionID, true, false, "")
	if err != nil {
		return err
	}
	if len(docs) == 0 {
		return nil
	}
	prefix := s.filesCollectionResource(sessionID) + "/"
	writes := make([]fsWrite, 0, len(docs))
	for _, doc := range docs {
		docOwner, hasOwner := docOwnerFromFields(doc.Fields)
		if !hasOwner || docOwner != owner {
			return fmt.Errorf("delete session workspace %q: %w", sessionID, ErrWorkspaceTenantMismatch)
		}
		if !strings.HasPrefix(doc.Name, prefix) {
			return fmt.Errorf("delete session workspace %q: unexpected document name %q", sessionID, doc.Name)
		}
		writes = append(writes, fsWrite{Delete: doc.Name})
	}
	if err := s.commitWrites(ctx, writes); err != nil {
		return fmt.Errorf("delete session workspace %q: %w", sessionID, err)
	}
	return nil
}

// CleanLeftover deletes leftover remote documents for sessionID when they belong
// to ownerSubject or to an empty unauthenticated owner (""), while rejecting
// documents owned by a different non-empty owner or missing ownerSubject (S5b).
func (s *FirestoreWorkspaceStore) CleanLeftover(ctx context.Context, sessionID, ownerSubject string) error {
	if err := ValidateSessionID(sessionID); err != nil {
		return err
	}
	owner := strings.TrimSpace(ownerSubject)
	docs, err := s.listFileDocuments(ctx, sessionID, true, false, "")
	if err != nil {
		return err
	}
	if len(docs) == 0 {
		return nil
	}
	prefix := s.filesCollectionResource(sessionID) + "/"
	writes := make([]fsWrite, 0, len(docs))
	for _, doc := range docs {
		docOwner, hasOwner := docOwnerFromFields(doc.Fields)
		if !hasOwner || (docOwner != owner && docOwner != "") {
			return fmt.Errorf("clean leftover workspace %q: %w", sessionID, ErrWorkspaceTenantMismatch)
		}
		if !strings.HasPrefix(doc.Name, prefix) {
			return fmt.Errorf("clean leftover workspace %q: unexpected document name %q", sessionID, doc.Name)
		}
		writes = append(writes, fsWrite{Delete: doc.Name})
	}
	if err := s.commitWrites(ctx, writes); err != nil {
		return fmt.Errorf("clean leftover workspace %q: %w", sessionID, err)
	}
	return nil
}

func (s *FirestoreWorkspaceStore) scanLocalWorkspace(
	ctx context.Context,
	sessionID, sessionDir string,
	baseline WorkspaceSnapshot,
) (localWorkspaceScan, error) {
	realDir, err := filepath.EvalSymlinks(sessionDir)
	if err != nil {
		return localWorkspaceScan{}, fmt.Errorf("resolve session dir for flush: %w", err)
	}
	rfs, err := os.OpenRoot(realDir)
	if err != nil {
		return localWorkspaceScan{}, fmt.Errorf("open workspace root for flush: %w", err)
	}
	defer func() { _ = rfs.Close() }()

	scan := localWorkspaceScan{
		currentFiles: make(map[string]string),
	}
	eligibleCount := 0

	walkErr := filepath.WalkDir(realDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if p == realDir {
			return nil
		}
		rel, relErr := filepath.Rel(realDir, p)
		if relErr != nil {
			return relErr
		}
		slashRel := filepath.ToSlash(rel)
		if isAgentsPath(slashRel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(filepath.Base(slashRel), ".ah-tmp-") {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			scan.skippedSymlinks++
			s.logger.WarnContext(ctx, "skipping symlink during workspace persistence", "session_id", sessionID, "path", slashRel)
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if _, resErr := ResolvePath(realDir, slashRel); resErr != nil {
			return fmt.Errorf("flush path %q: %w", slashRel, resErr)
		}

		data, isBinary, readErr := s.readPersistableFile(rfs, slashRel)
		if readErr != nil {
			if errors.Is(readErr, ErrWorkspaceFileTooLarge) {
				scan.skippedOversized++
				s.logger.WarnContext(ctx, "skipping oversized workspace file during persistence",
					"session_id", sessionID,
					"path", slashRel,
					"max_file_bytes", s.maxFileBytes,
				)
				return nil
			}
			return readErr
		}
		if isBinary {
			scan.skippedBinary++
			s.logger.WarnContext(ctx, "skipping non-text workspace file during persistence", "session_id", sessionID, "path", slashRel)
			return nil
		}

		eligibleCount++
		if eligibleCount > s.maxFiles {
			return fmt.Errorf("flush session %q exceeds %d files: %w", sessionID, s.maxFiles, ErrWorkspaceFileCountExceeded)
		}

		digest := sha256Hex(data)
		scan.currentFiles[slashRel] = digest
		if baseline.Files[slashRel] == digest {
			scan.unchanged++
			return nil
		}
		scan.toWrite = append(scan.toWrite, dirtyWorkspaceFile{
			relPath: slashRel,
			content: string(data),
			sha256:  digest,
			size:    int64(len(data)),
		})
		return nil
	})
	if walkErr != nil {
		return localWorkspaceScan{}, walkErr
	}

	for relPath := range baseline.Files {
		if _, ok := scan.currentFiles[relPath]; !ok {
			scan.toDelete = append(scan.toDelete, relPath)
		}
	}
	sort.Slice(scan.toWrite, func(i, j int) bool { return scan.toWrite[i].relPath < scan.toWrite[j].relPath })
	sort.Strings(scan.toDelete)
	return scan, nil
}

// readPersistableFile opens slashRel inside rfs without blocking on FIFOs and
// returns (bytes, false, nil) for UTF-8 text within s.maxFileBytes,
// (nil, true, nil) for binary/non-UTF-8 or non-regular files, or
// ErrWorkspaceFileTooLarge for UTF-8 text files exceeding s.maxFileBytes.
func (s *FirestoreWorkspaceStore) readPersistableFile(rfs *os.Root, slashRel string) ([]byte, bool, error) {
	f, err := rfs.OpenFile(filepath.Clean(slashRel), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("open workspace file %q: %w", slashRel, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("stat workspace file %q: %w", slashRel, err)
	}
	if !info.Mode().IsRegular() {
		return nil, true, nil
	}
	if info.Size() > s.maxFileBytes {
		prefix, err := io.ReadAll(io.LimitReader(f, binarySniffPrefixBytes))
		if err != nil {
			return nil, false, fmt.Errorf("sniff workspace file %q: %w", slashRel, err)
		}
		if !isValidUTF8TextPrefix(prefix) {
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("workspace file %q (%d bytes > %d): %w", slashRel, info.Size(), s.maxFileBytes, ErrWorkspaceFileTooLarge)
	}

	data, err := io.ReadAll(io.LimitReader(f, s.maxFileBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("read workspace file %q: %w", slashRel, err)
	}
	if int64(len(data)) > s.maxFileBytes {
		sniffLen := min(len(data), binarySniffPrefixBytes)
		if !isValidUTF8TextPrefix(data[:sniffLen]) {
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("workspace file %q (>%d bytes): %w", slashRel, s.maxFileBytes, ErrWorkspaceFileTooLarge)
	}
	if !isValidUTF8Text(data) {
		return nil, true, nil
	}
	return data, false, nil
}

func (s *FirestoreWorkspaceStore) verifyRemoteOwnershipInTx(ctx context.Context, sessionID, owner, tx string) (map[string]fsDocument, error) {
	docs, err := s.listFileDocuments(ctx, sessionID, true, false, tx)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]fsDocument, len(docs))
	for _, doc := range docs {
		docOwner, hasOwner := docOwnerFromFields(doc.Fields)
		if !hasOwner || docOwner != owner {
			return nil, fmt.Errorf("flush session %q: %w", sessionID, ErrWorkspaceTenantMismatch)
		}
		if doc.Name != "" {
			byName[doc.Name] = doc
		}
	}
	return byName, nil
}

func (s *FirestoreWorkspaceStore) listFileDocuments(ctx context.Context, sessionID string, ownerOnly bool, enforceCap bool, tx string) ([]fsDocument, error) {
	base := s.filesCollectionURL(sessionID)
	pageSize := firestoreFullListPageSize
	if ownerOnly {
		pageSize = firestoreOwnerListPageSize
	}
	var all []fsDocument
	pageToken := ""

	for range firestoreMaxListPages {
		q := url.Values{}
		q.Set("pageSize", strconv.Itoa(pageSize))
		if ownerOnly {
			q.Set("mask.fieldPaths", "ownerSubject")
		}
		if tx != "" {
			q.Set("transaction", tx)
		}
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}
		raw, err := s.doJSON(ctx, http.MethodGet, base+"?"+q.Encode(), nil, firestoreMaxListResp)
		if err != nil {
			return nil, fmt.Errorf("firestore list workspace files %q: %w", sessionID, err)
		}
		var page fsListDocumentsResponse
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, fmt.Errorf("decode firestore workspace files %q: %w", sessionID, err)
		}
		all = append(all, page.Documents...)
		if enforceCap && len(all) > s.maxFiles {
			return nil, fmt.Errorf("firestore workspace %q exceeds %d files: %w", sessionID, s.maxFiles, ErrWorkspaceFileCountExceeded)
		}
		if page.NextPageToken == "" || page.NextPageToken == pageToken {
			return all, nil
		}
		pageToken = page.NextPageToken
	}
	return nil, fmt.Errorf("firestore list workspace files %q exceeded pagination limit", sessionID)
}

func (s *FirestoreWorkspaceStore) buildFileDocument(sessionID, owner string, item dirtyWorkspaceFile, now time.Time) fsDocument {
	updatedAt := now.UTC().Format(time.RFC3339Nano)
	sizeStr := strconv.FormatInt(item.size, 10)
	relPath := item.relPath
	ownerCopy := owner
	content := item.content
	digest := item.sha256
	fields := map[string]fsValue{
		"path":         {StringValue: &relPath},
		"ownerSubject": {StringValue: &ownerCopy},
		"content":      {StringValue: &content},
		"sha256":       {StringValue: &digest},
		"sizeBytes":    {IntegerValue: &sizeStr},
		"updatedAt":    {TimestampValue: &updatedAt},
	}
	if s.ttl > 0 {
		expireAt := now.Add(s.ttl).UTC().Format(time.RFC3339Nano)
		fields["expireAt"] = fsValue{TimestampValue: &expireAt}
	}
	return fsDocument{
		Name:   s.fileDocResource(sessionID, fileDocID(item.relPath)),
		Fields: fields,
	}
}

func (s *FirestoreWorkspaceStore) commitWrites(ctx context.Context, writes []fsWrite) error {
	if len(writes) == 0 {
		return nil
	}
	endpoint := s.commitURL()
	for start := 0; start < len(writes); start += firestoreMaxCommitWrites {
		end := min(start+firestoreMaxCommitWrites, len(writes))
		if _, err := s.doJSON(ctx, http.MethodPost, endpoint, fsCommitRequest{Writes: writes[start:end]}, firestoreMaxDocResp); err != nil {
			return err
		}
	}
	return nil
}

func screenDirtyFiles(ctx context.Context, sessionID string, items []dirtyWorkspaceFile, screener ContentScreener) error {
	if len(items) == 1 {
		item := items[0]
		if err := screener.ScreenWorkspaceFile(ctx, item.relPath, item.content); err != nil {
			return wrapScreenError(sessionID, item.relPath, err)
		}
		return nil
	}

	workers := min(len(items), maxFlushScreenWorkers)
	screenCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan int, len(items))
	for i := range items {
		jobs <- i
	}
	close(jobs)

	errs := make([]error, len(items))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if screenCtx.Err() != nil {
					return
				}
				item := items[idx]
				if err := screener.ScreenWorkspaceFile(screenCtx, item.relPath, item.content); err != nil {
					errs[idx] = wrapScreenError(sessionID, item.relPath, err)
					cancel()
					return
				}
			}
		}()
	}
	wg.Wait()

	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func wrapScreenError(sessionID, relPath string, err error) error {
	if errors.Is(err, ErrWorkspaceContentBlocked) {
		return fmt.Errorf("flush session %q file %q: %w", sessionID, relPath, err)
	}
	return fmt.Errorf("flush session %q file %q: %w: %v", sessionID, relPath, ErrWorkspaceContentBlocked, err)
}

func localFileMatchesSHA(rfs *os.Root, relPath, expectedSHA string, expectedSize int64) bool {
	f, err := rfs.OpenFile(filepath.Clean(relPath), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != expectedSize {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(f, expectedSize+1))
	if err != nil || int64(len(data)) != expectedSize {
		return false
	}
	return sha256Hex(data) == expectedSHA
}

func (s *FirestoreWorkspaceStore) beginTransaction(ctx context.Context) (string, error) {
	raw, err := s.doJSON(ctx, http.MethodPost, s.beginTransactionURL(), fsBeginTransactionRequest{
		Options: &fsTransactionOptions{ReadWrite: &fsReadWriteOptions{}},
	}, firestoreMaxDocResp)
	if err != nil {
		return "", err
	}
	var resp fsBeginTransactionResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", fmt.Errorf("decode beginTransaction response: %w", err)
	}
	if strings.TrimSpace(resp.Transaction) == "" {
		return "", errors.New("beginTransaction response missing transaction id")
	}
	return resp.Transaction, nil
}

func (s *FirestoreWorkspaceStore) commitTransaction(ctx context.Context, tx string, writes []fsWrite) (fsCommitResponse, error) {
	raw, err := s.doJSON(ctx, http.MethodPost, s.commitURL(), fsCommitRequest{
		Writes:      writes,
		Transaction: tx,
	}, firestoreMaxDocResp)
	if err != nil {
		return fsCommitResponse{}, err
	}
	var resp fsCommitResponse
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &resp); err != nil {
			return fsCommitResponse{}, fmt.Errorf("decode commit response: %w", err)
		}
	}
	return resp, nil
}

func (s *FirestoreWorkspaceStore) rollbackTransaction(ctx context.Context, tx string) error {
	_, err := s.doJSON(ctx, http.MethodPost, s.rollbackURL(), fsRollbackRequest{Transaction: tx}, firestoreMaxDocResp)
	return err
}

func isFirestoreConflict(err error) bool {
	var ae *firestoreAPIError
	if !errors.As(err, &ae) {
		return false
	}
	if ae.status == http.StatusConflict {
		return true
	}
	if ae.status != http.StatusBadRequest && ae.status != http.StatusNotFound {
		return false
	}
	var payload struct {
		Error struct {
			Status string `json:"status"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(ae.body), &payload) != nil {
		return false
	}
	switch payload.Error.Status {
	case "ABORTED", "ALREADY_EXISTS", "FAILED_PRECONDITION", "NOT_FOUND":
		return true
	default:
		return false
	}
}

func (s *FirestoreWorkspaceStore) beginTransactionURL() string {
	return fmt.Sprintf("%s/projects/%s/databases/%s/documents:beginTransaction", s.baseURL, s.projectID, s.database)
}

func (s *FirestoreWorkspaceStore) rollbackURL() string {
	return fmt.Sprintf("%s/projects/%s/databases/%s/documents:rollback", s.baseURL, s.projectID, s.database)
}

func (s *FirestoreWorkspaceStore) commitURL() string {
	return fmt.Sprintf("%s/projects/%s/databases/%s/documents:commit", s.baseURL, s.projectID, s.database)
}

func (s *FirestoreWorkspaceStore) filesCollectionResource(sessionID string) string {
	return fmt.Sprintf("projects/%s/databases/%s/documents/%s/%s/files", s.projectID, s.database, s.collection, sessionID)
}

func (s *FirestoreWorkspaceStore) fileDocResource(sessionID, docID string) string {
	return s.filesCollectionResource(sessionID) + "/" + docID
}

func (s *FirestoreWorkspaceStore) filesCollectionURL(sessionID string) string {
	return s.baseURL + "/" + s.filesCollectionResource(sessionID)
}

func (s *FirestoreWorkspaceStore) fileDocURL(sessionID, docID string) string {
	return s.filesCollectionURL(sessionID) + "/" + docID
}

func fileDocID(relPath string) string {
	return sha256Hex([]byte(relPath))
}

type firestoreAPIError struct {
	status int
	url    string
	body   string
}

func (e *firestoreAPIError) Error() string {
	return fmt.Sprintf("Firestore API %s returned HTTP %d: %s", e.url, e.status, e.body)
}

func (s *FirestoreWorkspaceStore) doJSON(ctx context.Context, method, reqURL string, body any, maxBytes int64) ([]byte, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal firestore request: %w", err)
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build firestore request %s: %w", method, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	tok, err := s.tokens.AccessToken(ctx)
	if err != nil {
		return nil, fmt.Errorf("firestore auth: %w", err)
	}
	gcpauth.ApplyAuthHeaders(req, tok, s.projectID)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("firestore %s %s: %w", method, reqURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read firestore response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > maxFirestoreAPIErrorBodyBytes {
			cut := maxFirestoreAPIErrorBodyBytes
			for cut > 0 && !utf8.RuneStart(trimmed[cut]) {
				cut--
			}
			trimmed = trimmed[:cut]
		}
		return nil, &firestoreAPIError{
			status: resp.StatusCode,
			url:    reqURL,
			body:   string(trimmed),
		}
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("firestore response exceeded maximum size of %d bytes", maxBytes)
	}
	return raw, nil
}

// Firestore REST v1 Value / Document wire types.

type fsValue struct {
	StringValue    *string `json:"stringValue,omitempty"`
	IntegerValue   *string `json:"integerValue,omitempty"`
	TimestampValue *string `json:"timestampValue,omitempty"`
}

type fsDocument struct {
	Name       string             `json:"name,omitempty"`
	Fields     map[string]fsValue `json:"fields,omitempty"`
	UpdateTime string             `json:"updateTime,omitempty"`
}

type fsListDocumentsResponse struct {
	Documents     []fsDocument `json:"documents,omitempty"`
	NextPageToken string       `json:"nextPageToken,omitempty"`
}

type fsBeginTransactionRequest struct {
	Options *fsTransactionOptions `json:"options,omitempty"`
}

type fsTransactionOptions struct {
	ReadWrite *fsReadWriteOptions `json:"readWrite,omitempty"`
}

type fsReadWriteOptions struct{}

type fsBeginTransactionResponse struct {
	Transaction string `json:"transaction"`
}

type fsRollbackRequest struct {
	Transaction string `json:"transaction"`
}

type fsPrecondition struct {
	Exists     *bool  `json:"exists,omitempty"`
	UpdateTime string `json:"updateTime,omitempty"`
}

type fsCommitRequest struct {
	Writes      []fsWrite `json:"writes"`
	Transaction string    `json:"transaction,omitempty"`
}

type fsCommitResponse struct {
	WriteResults []fsWriteResult `json:"writeResults,omitempty"`
	CommitTime   string          `json:"commitTime,omitempty"`
}

type fsWriteResult struct {
	UpdateTime string `json:"updateTime,omitempty"`
}

type fsWrite struct {
	Update          *fsDocument     `json:"update,omitempty"`
	Delete          string          `json:"delete,omitempty"`
	CurrentDocument *fsPrecondition `json:"currentDocument,omitempty"`
}

func docOwnerFromFields(fields map[string]fsValue) (string, bool) {
	raw, ok := stringFieldOK(fields, "ownerSubject")
	if !ok {
		return "", false
	}
	return strings.TrimSpace(raw), true
}

func stringField(fields map[string]fsValue, key string) string {
	s, _ := stringFieldOK(fields, key)
	return s
}

func isDocumentExpired(fields map[string]fsValue, now time.Time) (bool, error) {
	if fields == nil {
		return false, nil
	}
	v, ok := fields["expireAt"]
	if !ok {
		return false, nil
	}
	if v.TimestampValue == nil {
		return false, errors.New("malformed expireAt field: missing timestampValue")
	}
	raw := strings.TrimSpace(*v.TimestampValue)
	expireAt, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return false, fmt.Errorf("malformed expireAt timestamp %q: %w", raw, err)
	}
	return !expireAt.After(now), nil
}

func stringFieldOK(fields map[string]fsValue, key string) (string, bool) {
	if fields == nil {
		return "", false
	}
	v, ok := fields[key]
	if !ok || v.StringValue == nil {
		return "", false
	}
	return *v.StringValue, true
}
