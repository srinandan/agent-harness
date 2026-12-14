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
	"syscall"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

const (
	defaultFirestoreBaseURL = "https://firestore.googleapis.com/v1"
	firestoreListPageSize   = 15       // 15 * 512 KiB max file = 7.5 MiB raw, safely under 16 MiB list cap
	firestoreMaxListPages   = 40       // covers up to 600 docs (> MaxAllowedWorkspacePersistFiles=500)
	firestoreMaxDocResp     = 2 << 20  // 2 MiB cap for single document responses
	firestoreMaxListResp    = 16 << 20 // 16 MiB cap for paginated list responses
	binarySniffPrefixBytes  = 8192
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
	docs, err := s.listFileDocuments(ctx, sessionID, false, true)
	if err != nil {
		return WorkspaceSnapshot{}, err
	}

	type validatedFile struct {
		relPath string
		content []byte
		sha256  string
	}
	files := make([]validatedFile, 0, len(docs))
	seenPaths := make(map[string]struct{}, len(docs))
	for _, doc := range docs {
		docOwner := strings.TrimSpace(stringField(doc.Fields, "ownerSubject"))
		if docOwner != owner {
			return WorkspaceSnapshot{}, fmt.Errorf("hydrate session %q: %w", sessionID, ErrWorkspaceTenantMismatch)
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
	for _, f := range files {
		if err := writeWorkspaceFileInDir(realDir, f.relPath, f.content); err != nil {
			return WorkspaceSnapshot{}, fmt.Errorf("hydrate session %q write %q: %w", sessionID, f.relPath, err)
		}
		snapFiles[f.relPath] = f.sha256
	}
	return WorkspaceSnapshot{
		OwnerSubject: owner,
		Hydrated:     true,
		Files:        snapFiles,
	}, nil
}

type dirtyWorkspaceFile struct {
	relPath string
	content string
	sha256  string
	size    int64
}

type localWorkspaceScan struct {
	currentFiles    map[string]string
	toWrite         []dirtyWorkspaceFile
	toDelete        []string
	unchanged       int
	skippedBinary   int
	skippedSymlinks int
}

// Flush scans sessionDir, screens created/modified UTF-8 text files via
// screener, verifies tenant ownership, writes dirty files, and deletes files
// removed since baseline.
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

	res := FlushResult{
		Snapshot: WorkspaceSnapshot{
			OwnerSubject: owner,
			Hydrated:     true,
			Files:        scan.currentFiles,
		},
		Unchanged:       scan.unchanged,
		SkippedBinary:   scan.skippedBinary,
		SkippedSymlinks: scan.skippedSymlinks,
	}
	if len(scan.toWrite) == 0 && len(scan.toDelete) == 0 {
		return res, nil
	}

	// Screen every created/modified file before issuing any Firestore writes.
	if screener != nil {
		for _, item := range scan.toWrite {
			if err := screener.ScreenWorkspaceFile(ctx, item.relPath, item.content); err != nil {
				if errors.Is(err, ErrWorkspaceContentBlocked) {
					return FlushResult{}, fmt.Errorf("flush session %q file %q: %w", sessionID, item.relPath, err)
				}
				return FlushResult{}, fmt.Errorf("flush session %q file %q: %w: %v", sessionID, item.relPath, ErrWorkspaceContentBlocked, err)
			}
		}
	}

	// Verify existing Firestore documents belong to owner before mutating.
	if err := s.verifyRemoteOwnership(ctx, sessionID, owner); err != nil {
		return FlushResult{}, err
	}

	now := s.now().UTC()
	for _, item := range scan.toWrite {
		if err := s.putFileDocument(ctx, sessionID, owner, item, now); err != nil {
			return FlushResult{}, err
		}
		res.Written++
	}
	for _, relPath := range scan.toDelete {
		if err := s.deleteFileDocumentByURL(ctx, s.fileDocURL(sessionID, fileDocID(relPath))); err != nil {
			return FlushResult{}, err
		}
		res.Deleted++
	}
	return res, nil
}

// Delete removes all persisted workspace file documents for sessionID after
// verifying every document belongs to ownerSubject.
func (s *FirestoreWorkspaceStore) Delete(ctx context.Context, sessionID, ownerSubject string) error {
	if err := ValidateSessionID(sessionID); err != nil {
		return err
	}
	owner := strings.TrimSpace(ownerSubject)
	docs, err := s.listFileDocuments(ctx, sessionID, true, false)
	if err != nil {
		return err
	}
	for _, doc := range docs {
		if strings.TrimSpace(stringField(doc.Fields, "ownerSubject")) != owner {
			return fmt.Errorf("delete session workspace %q: %w", sessionID, ErrWorkspaceTenantMismatch)
		}
	}
	prefix := s.filesCollectionResource(sessionID) + "/"
	for _, doc := range docs {
		if !strings.HasPrefix(doc.Name, prefix) {
			return fmt.Errorf("delete session workspace %q: unexpected document name %q", sessionID, doc.Name)
		}
		docURL := s.baseURL + "/" + strings.TrimLeft(doc.Name, "/")
		if err := s.deleteFileDocumentByURL(ctx, docURL); err != nil {
			return err
		}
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

func (s *FirestoreWorkspaceStore) verifyRemoteOwnership(ctx context.Context, sessionID, owner string) error {
	docs, err := s.listFileDocuments(ctx, sessionID, true, false)
	if err != nil {
		return err
	}
	for _, doc := range docs {
		if strings.TrimSpace(stringField(doc.Fields, "ownerSubject")) != owner {
			return fmt.Errorf("flush session %q: %w", sessionID, ErrWorkspaceTenantMismatch)
		}
	}
	return nil
}

func (s *FirestoreWorkspaceStore) listFileDocuments(ctx context.Context, sessionID string, ownerOnly bool, enforceCap bool) ([]fsDocument, error) {
	base := s.filesCollectionURL(sessionID)
	var all []fsDocument
	pageToken := ""

	for range firestoreMaxListPages {
		q := url.Values{}
		q.Set("pageSize", strconv.Itoa(firestoreListPageSize))
		if ownerOnly {
			q.Set("mask.fieldPaths", "ownerSubject")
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

func (s *FirestoreWorkspaceStore) putFileDocument(ctx context.Context, sessionID, owner string, item dirtyWorkspaceFile, now time.Time) error {
	updatedAt := now.UTC().Format(time.RFC3339Nano)
	sizeStr := strconv.FormatInt(item.size, 10)
	fields := map[string]fsValue{
		"path":         {StringValue: &item.relPath},
		"ownerSubject": {StringValue: &owner},
		"content":      {StringValue: &item.content},
		"sha256":       {StringValue: &item.sha256},
		"sizeBytes":    {IntegerValue: &sizeStr},
		"updatedAt":    {TimestampValue: &updatedAt},
	}
	if s.ttl > 0 {
		expireAt := now.Add(s.ttl).UTC().Format(time.RFC3339Nano)
		fields["expireAt"] = fsValue{TimestampValue: &expireAt}
	}

	endpoint := s.fileDocURL(sessionID, fileDocID(item.relPath))
	if _, err := s.doJSON(ctx, http.MethodPatch, endpoint, fsDocument{Fields: fields}, firestoreMaxDocResp); err != nil {
		return fmt.Errorf("firestore write workspace file %q: %w", item.relPath, err)
	}
	return nil
}

func (s *FirestoreWorkspaceStore) deleteFileDocumentByURL(ctx context.Context, endpoint string) error {
	_, err := s.doJSON(ctx, http.MethodDelete, endpoint, nil, firestoreMaxDocResp)
	if err != nil {
		var ae *firestoreAPIError
		if errors.As(err, &ae) && ae.status == http.StatusNotFound {
			return nil
		}
		return fmt.Errorf("firestore delete workspace file: %w", err)
	}
	return nil
}

func (s *FirestoreWorkspaceStore) filesCollectionResource(sessionID string) string {
	return fmt.Sprintf("projects/%s/databases/%s/documents/%s/%s/files", s.projectID, s.database, s.collection, sessionID)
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
		if int64(len(raw)) > maxBytes {
			raw = raw[:maxBytes]
		}
		return nil, &firestoreAPIError{
			status: resp.StatusCode,
			url:    reqURL,
			body:   strings.TrimSpace(string(raw)),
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
	Name   string             `json:"name,omitempty"`
	Fields map[string]fsValue `json:"fields,omitempty"`
}

type fsListDocumentsResponse struct {
	Documents     []fsDocument `json:"documents,omitempty"`
	NextPageToken string       `json:"nextPageToken,omitempty"`
}

func stringField(fields map[string]fsValue, key string) string {
	s, _ := stringFieldOK(fields, key)
	return s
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
