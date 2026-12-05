package s3

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
	"github.com/daviantegroup/drive-bucket/internal/quota"
)

const maxUserMetadataBytes = 2048

var (
	errMetadataTooLarge = errors.New("s3: user metadata exceeds 2 KiB limit")
	errInvalidMetadata  = errors.New("s3: invalid user metadata header")
)

var unsupportedSubresources = map[string]bool{
	"accelerate":          true,
	"acl":                 true,
	"analytics":           true,
	"attributes":          true,
	"cors":                true,
	"encryption":          true,
	"intelligent-tiering": true,
	"inventory":           true,
	"legal-hold":          true,
	"lifecycle":           true,
	"logging":             true,
	"metrics":             true,
	"notification":        true,
	"object-lock":         true,
	"ownershipcontrols":   true,
	"policy":              true,
	"policystatus":        true,
	"publicaccessblock":   true,
	"replication":         true,
	"requestpayment":      true,
	"restore":             true,
	"retention":           true,
	"select":              true,
	"tagging":             true,
	"torrent":             true,
	"versions":            true,
	"website":             true,
}

func firstUnsupportedSubresource(q url.Values) (string, bool) {
	for k := range q {
		lk := strings.ToLower(strings.TrimSpace(k))
		if unsupportedSubresources[lk] {
			return k, true
		}
	}
	return "", false
}

func hasQueryParam(q url.Values, name string) bool {
	for k := range q {
		if strings.EqualFold(strings.TrimSpace(k), name) {
			return true
		}
	}
	return false
}

// Server is a native, path-style S3-compatible HTTP gateway.
type Server struct {
	engine        *engine.Engine
	auth          *Authenticator
	metrics       *metrics.Registry
	logger        *slog.Logger
	maxObjectSize int64
	reqSeq        atomic.Uint64
}

// NewServer creates a native S3 HTTP handler.
func NewServer(eng *engine.Engine, auth *Authenticator, reg *metrics.Registry, logger *slog.Logger, maxObjectSize int64) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	var seedBuf [4]byte
	_, _ = rand.Read(seedBuf[:])
	srv := &Server{
		engine:        eng,
		auth:          auth,
		metrics:       reg,
		logger:        logger,
		maxObjectSize: maxObjectSize,
	}
	srv.reqSeq.Store(uint64(binary.BigEndian.Uint32(seedBuf[:])) << 32)
	return srv
}

func (s *Server) nextRequestID() string {
	return fmt.Sprintf("%016X", s.reqSeq.Add(1))
}

// parseBucketAndKey extracts bucket and object key from r.URL.EscapedPath(),
// unescaping each segment exactly once so %2F, %2B, and %20 round-trip cleanly.
func parseBucketAndKey(r *http.Request) (bucket, key string, hasKey bool, ok bool) {
	escaped := strings.TrimPrefix(r.URL.EscapedPath(), "/")
	if escaped == "" {
		return "", "", false, true
	}
	rawBucket, rawKey, cut := strings.Cut(escaped, "/")
	b, err := url.PathUnescape(rawBucket)
	if err != nil {
		return "", "", false, false
	}
	if !cut || rawKey == "" {
		return b, "", false, true
	}
	k, err := url.PathUnescape(rawKey)
	if err != nil {
		return "", "", false, false
	}
	return b, k, true, true
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.metrics.S3RequestsTotal.Add(1)

	reqID := s.nextRequestID()
	w.Header().Set("Server", "drive-bucket")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("x-amz-request-id", reqID)

	principal, streamCtx, err := s.auth.AuthenticateWithStream(r)
	if err != nil {
		s.metrics.S3AuthFailures.Add(1)
		s.writeError(w, r, http.StatusForbidden, "AccessDenied", err.Error())
		return
	}

	bucket, key, hasKey, ok := parseBucketAndKey(r)
	if !ok {
		s.writeError(w, r, http.StatusBadRequest, "InvalidURI", "malformed percent-encoded URI")
		return
	}
	if bucket == "" {
		if r.Method == http.MethodGet {
			s.handleListBuckets(w, r, principal)
			return
		}
		s.writeError(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed on service root")
		return
	}

	if s.engine.IsSystemBucket(bucket) {
		s.writeError(w, r, http.StatusForbidden, "AccessDenied", "system virtual drive bucket cannot be accessed via S3")
		return
	}

	if !hasKey {
		s.handleBucket(w, r, principal, bucket)
		return
	}
	s.handleObject(w, r, principal, streamCtx, bucket, key)
}

func (s *Server) handleListBuckets(w http.ResponseWriter, _ *http.Request, principal Credential) {
	buckets := s.engine.ListBuckets()
	res := listAllMyBucketsResult{
		Xmlns: s3XMLNS,
		Owner: bucketOwner{ID: "drive-bucket", DisplayName: "drive-bucket"},
	}
	for _, b := range buckets {
		if !principal.CanRead(b.Name) {
			continue
		}
		res.Buckets = append(res.Buckets, bucketSummary{
			Name:         b.Name,
			CreationDate: b.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	s.writeXML(w, http.StatusOK, res)
}

func (s *Server) handleBucket(w http.ResponseWriter, r *http.Request, principal Credential, bucket string) {
	q := r.URL.Query()

	// Check bucket-level RBAC before subresource routing so unauthorized callers never probe subresources.
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !principal.CanRead(bucket) {
			s.writeError(w, r, http.StatusForbidden, "AccessDenied", "access to bucket denied")
			return
		}
	case http.MethodPost:
		if !principal.CanWrite(bucket) {
			s.writeError(w, r, http.StatusForbidden, "AccessDenied", "write access to bucket denied")
			return
		}
	case http.MethodPut, http.MethodDelete:
		// Unsupported subresources on PUT/DELETE (e.g. ?lifecycle, ?policy, ?tagging) must return 501
		// for authorized writers/admins and must NEVER fall through to CreateBucket or DeleteBucket!
		if !principal.CanWrite(bucket) && !principal.CanAdmin() {
			s.writeError(w, r, http.StatusForbidden, "AccessDenied", "access to bucket denied")
			return
		}
	default:
		s.writeError(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "unsupported bucket method")
		return
	}

	if sub, unsupported := firstUnsupportedSubresource(q); unsupported {
		s.writeError(w, r, http.StatusNotImplemented, "NotImplemented", fmt.Sprintf("bucket subresource %q is not implemented", sub))
		return
	}

	// Intercept known bucket subresources strictly by allowed HTTP method so they never fall through to CRUD.
	if hasQueryParam(q, "versioning") {
		if r.Method != http.MethodGet {
			s.writeError(w, r, http.StatusNotImplemented, "NotImplemented", "bucket versioning modification is not implemented")
			return
		}
		if !s.engine.BucketExists(bucket) {
			s.writeError(w, r, http.StatusNotFound, "NoSuchBucket", "bucket does not exist")
			return
		}
		s.writeXML(w, http.StatusOK, versioningConfigurationResult{Xmlns: s3XMLNS})
		return
	}
	if hasQueryParam(q, "location") {
		if r.Method != http.MethodGet {
			s.writeError(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "location subresource only supports GET")
			return
		}
		if !s.engine.BucketExists(bucket) {
			s.writeError(w, r, http.StatusNotFound, "NoSuchBucket", "bucket does not exist")
			return
		}
		s.writeXML(w, http.StatusOK, locationConstraintResult{Xmlns: s3XMLNS, Region: s.auth.region})
		return
	}
	if hasQueryParam(q, "uploads") {
		if r.Method != http.MethodGet {
			s.writeError(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "bucket uploads subresource only supports GET")
			return
		}
		s.handleListMultipartUploads(w, r, bucket)
		return
	}
	if hasQueryParam(q, "delete") {
		if r.Method != http.MethodPost {
			s.writeError(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "delete subresource only supports POST")
			return
		}
		s.handleDeleteObjects(w, r, bucket)
		return
	}

	switch r.Method {
	case http.MethodPut:
		if !principal.CanAdmin() {
			s.writeError(w, r, http.StatusForbidden, "AccessDenied", "bucket creation requires admin role")
			return
		}
		encrypted := !strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Drive-Bucket-Encrypted")), "false")
		if err := s.engine.CreateBucketWithOptions(bucket, encrypted); err != nil {
			s.mapEngineError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusOK)

	case http.MethodHead:
		if !s.engine.BucketExists(bucket) {
			s.writeError(w, r, http.StatusNotFound, "NoSuchBucket", "bucket does not exist")
			return
		}
		w.WriteHeader(http.StatusOK)

	case http.MethodDelete:
		if !principal.CanAdmin() {
			s.writeError(w, r, http.StatusForbidden, "AccessDenied", "bucket deletion requires admin role")
			return
		}
		if err := s.engine.DeleteBucket(bucket); err != nil {
			s.mapEngineError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case http.MethodGet:
		s.handleListObjects(w, r, bucket)

	case http.MethodPost:
		s.writeError(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "unsupported bucket POST")
	}
}

func (s *Server) handleDeleteObjects(w http.ResponseWriter, r *http.Request, bucket string) {
	if !s.engine.BucketExists(bucket) {
		s.writeError(w, r, http.StatusNotFound, "NoSuchBucket", "bucket does not exist")
		return
	}
	var req deleteObjectsRequest
	if err := xml.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "MalformedXML", "invalid Delete XML")
		return
	}
	res := deleteObjectsResult{Xmlns: s3XMLNS}
	for _, item := range req.Objects {
		if item.Key == "" {
			continue
		}
		if err := s.engine.DeleteObject(r.Context(), bucket, item.Key); err != nil && !errors.Is(err, metadata.ErrObjectNotFound) {
			s.logger.Warn("batch delete error", "bucket", bucket, "key", item.Key, "err", err)
			res.Errors = append(res.Errors, deleteObjectError{
				Key:     item.Key,
				Code:    "InternalError",
				Message: "failed to delete object",
			})
			continue
		}
		if !req.Quiet {
			res.Deleted = append(res.Deleted, deleteObjectItem{Key: item.Key})
		}
	}
	s.writeXML(w, http.StatusOK, res)
}

func encodeS3KeyField(s string, urlEncode bool) string {
	if !urlEncode || s == "" {
		return s
	}
	parts := strings.Split(s, "/")
	for i, seg := range parts {
		parts[i] = awsURIEncode(seg)
	}
	return strings.Join(parts, "/")
}

func (s *Server) handleListObjects(w http.ResponseWriter, r *http.Request, bucket string) {
	q := r.URL.Query()
	encodingType := q.Get("encoding-type")
	if encodingType != "" && encodingType != "url" {
		s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "Invalid Encoding Method specified in Request")
		return
	}
	urlEnc := encodingType == "url"

	isV2 := q.Get("list-type") == "2"
	prefix := q.Get("prefix")
	delimiter := q.Get("delimiter")

	var cursor string
	var marker string
	var startAfter string
	var contToken string
	if isV2 {
		startAfter = q.Get("start-after")
		contToken = q.Get("continuation-token")
		if contToken != "" {
			cursor = contToken
		} else {
			cursor = startAfter
		}
	} else {
		marker = q.Get("marker")
		cursor = marker
	}

	maxKeys := 1000
	if mk := q.Get("max-keys"); mk != "" {
		n, err := strconv.Atoi(mk)
		if err != nil || n < 0 {
			s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "Argument maxKeys must be an integer >= 0")
			return
		}
		if n > 1000 {
			n = 1000
		}
		maxKeys = n
	}

	res := listBucketResult{
		Xmlns:        s3XMLNS,
		Name:         bucket,
		Prefix:       encodeS3KeyField(prefix, urlEnc),
		Delimiter:    encodeS3KeyField(delimiter, urlEnc),
		EncodingType: encodingType,
		MaxKeys:      maxKeys,
	}
	if isV2 {
		res.StartAfter = encodeS3KeyField(startAfter, urlEnc)
		res.ContinuationToken = contToken
	} else {
		encMarker := encodeS3KeyField(marker, urlEnc)
		res.Marker = &encMarker
	}

	if maxKeys == 0 {
		if !s.engine.BucketExists(bucket) {
			s.writeError(w, r, http.StatusNotFound, "NoSuchBucket", metadata.ErrBucketNotFound.Error())
			return
		}
		if isV2 {
			zero := 0
			res.KeyCount = &zero
		}
		s.writeXML(w, http.StatusOK, res)
		return
	}

	page, err := s.engine.ListObjectsPage(bucket, prefix, delimiter, cursor, maxKeys)
	if err != nil {
		s.mapEngineError(w, r, err)
		return
	}
	res.IsTruncated = page.IsTruncated
	if len(page.Objects) > 0 {
		res.Contents = make([]objectSummary, 0, len(page.Objects))
		for _, o := range page.Objects {
			res.Contents = append(res.Contents, objectSummary{
				Key:          encodeS3KeyField(o.Key, urlEnc),
				LastModified: o.LastModified.UTC().Format(time.RFC3339),
				ETag:         fmt.Sprintf("%q", o.ETag),
				Size:         o.Size,
				StorageClass: "STANDARD",
			})
		}
	}
	if len(page.CommonPrefixes) > 0 {
		res.CommonPrefixes = make([]commonPrefix, 0, len(page.CommonPrefixes))
		for _, cp := range page.CommonPrefixes {
			res.CommonPrefixes = append(res.CommonPrefixes, commonPrefix{Prefix: encodeS3KeyField(cp, urlEnc)})
		}
	}
	if isV2 {
		kc := len(res.Contents) + len(res.CommonPrefixes)
		res.KeyCount = &kc
		if page.IsTruncated {
			res.NextContinuationToken = page.NextContinuationToken
		}
	} else if page.IsTruncated {
		res.NextMarker = encodeS3KeyField(page.NextContinuationToken, urlEnc)
	}
	s.writeXML(w, http.StatusOK, res)
}

func (s *Server) handleListMultipartUploads(w http.ResponseWriter, r *http.Request, bucket string) {
	q := r.URL.Query()
	encodingType := q.Get("encoding-type")
	if encodingType != "" && encodingType != "url" {
		s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "Invalid Encoding Method specified in Request")
		return
	}
	urlEnc := encodingType == "url"

	prefix := q.Get("prefix")
	delimiter := q.Get("delimiter")
	keyMarker := q.Get("key-marker")
	uploadIDMarker := q.Get("upload-id-marker")
	maxUploads := 1000
	if mu := q.Get("max-uploads"); mu != "" {
		n, err := strconv.Atoi(mu)
		if err != nil || n < 0 {
			s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "Argument max-uploads must be an integer >= 0")
			return
		}
		if n > 1000 {
			n = 1000
		}
		maxUploads = n
	}

	uploads, err := s.engine.ListBucketMultipartUploads(bucket, prefix)
	if err != nil {
		s.mapEngineError(w, r, err)
		return
	}

	res := listMultipartUploadsResult{
		Xmlns:          s3XMLNS,
		Bucket:         bucket,
		KeyMarker:      encodeS3KeyField(keyMarker, urlEnc),
		UploadIdMarker: uploadIDMarker,
		Prefix:         encodeS3KeyField(prefix, urlEnc),
		Delimiter:      encodeS3KeyField(delimiter, urlEnc),
		EncodingType:   encodingType,
		MaxUploads:     maxUploads,
	}
	if maxUploads == 0 {
		s.writeXML(w, http.StatusOK, res)
		return
	}

	seenPrefixes := make(map[string]bool)
	count := 0
	var lastKey, lastUploadID string
	for _, up := range uploads {
		if keyMarker != "" {
			if up.Key < keyMarker {
				continue
			}
			if up.Key == keyMarker && (uploadIDMarker == "" || up.UploadID <= uploadIDMarker) {
				continue
			}
		}
		if delimiter != "" {
			rest := strings.TrimPrefix(up.Key, prefix)
			if idx := strings.Index(rest, delimiter); idx >= 0 {
				cp := prefix + rest[:idx+len(delimiter)]
				if cp <= keyMarker {
					continue
				}
				if seenPrefixes[cp] {
					continue
				}
				if count >= maxUploads {
					res.IsTruncated = true
					break
				}
				seenPrefixes[cp] = true
				res.CommonPrefixes = append(res.CommonPrefixes, commonPrefix{Prefix: encodeS3KeyField(cp, urlEnc)})
				lastKey = cp
				lastUploadID = ""
				count++
				continue
			}
		}
		if count >= maxUploads {
			res.IsTruncated = true
			break
		}
		res.Uploads = append(res.Uploads, multipartUploadSummary{
			Key:          encodeS3KeyField(up.Key, urlEnc),
			UploadID:     up.UploadID,
			StorageClass: "STANDARD",
			Initiated:    up.CreatedAt.UTC().Format(time.RFC3339),
		})
		lastKey = up.Key
		lastUploadID = up.UploadID
		count++
	}
	if res.IsTruncated {
		res.NextKeyMarker = encodeS3KeyField(lastKey, urlEnc)
		res.NextUploadIdMarker = lastUploadID
	}
	s.writeXML(w, http.StatusOK, res)
}

func (s *Server) handleListParts(w http.ResponseWriter, r *http.Request, bucket, key, uploadID string) {
	q := r.URL.Query()
	encodingType := q.Get("encoding-type")
	if encodingType != "" && encodingType != "url" {
		s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "Invalid Encoding Method specified in Request")
		return
	}
	urlEnc := encodingType == "url"

	partMarker := 0
	if pm := q.Get("part-number-marker"); pm != "" {
		n, err := strconv.Atoi(pm)
		if err != nil || n < 0 {
			s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "Argument part-number-marker must be an integer >= 0")
			return
		}
		partMarker = n
	}
	maxParts := 1000
	if mp := q.Get("max-parts"); mp != "" {
		n, err := strconv.Atoi(mp)
		if err != nil || n < 0 {
			s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "Argument max-parts must be an integer >= 0")
			return
		}
		if n > 1000 {
			n = 1000
		}
		maxParts = n
	}

	up, err := s.engine.GetMultipartUpload(bucket, key, uploadID)
	if err != nil {
		s.mapEngineError(w, r, err)
		return
	}

	partNums := make([]int, 0, len(up.Parts))
	for pn := range up.Parts {
		if pn > partMarker {
			partNums = append(partNums, pn)
		}
	}
	sort.Ints(partNums)

	res := listPartsResult{
		Xmlns:            s3XMLNS,
		Bucket:           bucket,
		Key:              encodeS3KeyField(key, urlEnc),
		UploadID:         uploadID,
		StorageClass:     "STANDARD",
		PartNumberMarker: partMarker,
		MaxParts:         maxParts,
		EncodingType:     encodingType,
	}
	if maxParts == 0 {
		s.writeXML(w, http.StatusOK, res)
		return
	}
	if len(partNums) > maxParts {
		res.IsTruncated = true
		partNums = partNums[:maxParts]
		res.NextPartNumberMarker = partNums[len(partNums)-1]
	}
	for _, pn := range partNums {
		pm := up.Parts[pn]
		res.Parts = append(res.Parts, multipartPartSummary{
			PartNumber:   pm.PartNumber,
			LastModified: up.CreatedAt.UTC().Format(time.RFC3339),
			ETag:         fmt.Sprintf("%q", pm.ETag),
			Size:         pm.Size,
		})
	}
	s.writeXML(w, http.StatusOK, res)
}

func extractUserMetadata(h http.Header) (map[string]string, error) {
	var out map[string]string
	totalBytes := 0
	for k, vals := range h {
		lk := strings.ToLower(strings.TrimSpace(k))
		if !strings.HasPrefix(lk, "x-amz-meta-") {
			continue
		}
		metaKey := strings.TrimPrefix(lk, "x-amz-meta-")
		if metaKey == "" || hasControlChars(metaKey) {
			return nil, errInvalidMetadata
		}
		trimmed := make([]string, len(vals))
		for i, v := range vals {
			tv := strings.TrimSpace(v)
			if hasControlChars(tv) {
				return nil, errInvalidMetadata
			}
			trimmed[i] = tv
		}
		val := strings.Join(trimmed, ",")
		totalBytes += len(metaKey) + len(val)
		if totalBytes > maxUserMetadataBytes {
			return nil, errMetadataTooLarge
		}
		if out == nil {
			out = make(map[string]string)
		}
		out[metaKey] = val
	}
	return out, nil
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func (s *Server) handleObject(w http.ResponseWriter, r *http.Request, principal Credential, streamCtx *StreamingSigContext, bucket, key string) {
	q := r.URL.Query()
	uploadID := q.Get("uploadId")
	partNumStr := q.Get("partNumber")
	hasUploadsParam := hasQueryParam(q, "uploads")

	// Enforce bucket RBAC first so unauthorized callers always get 403 AccessDenied.
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !principal.CanRead(bucket) {
			s.writeError(w, r, http.StatusForbidden, "AccessDenied", "read access to bucket denied")
			return
		}
	case http.MethodPut, http.MethodPost, http.MethodDelete:
		if !principal.CanWrite(bucket) {
			s.writeError(w, r, http.StatusForbidden, "AccessDenied", "write access to bucket denied")
			return
		}
	default:
		s.writeError(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "unsupported object method")
		return
	}

	// Reject unsupported object subresources with 501 NotImplemented so they NEVER overwrite or delete objects!
	if sub, unsupported := firstUnsupportedSubresource(q); unsupported {
		s.writeError(w, r, http.StatusNotImplemented, "NotImplemented", fmt.Sprintf("object subresource %q is not implemented", sub))
		return
	}
	if hasQueryParam(q, "versioning") || hasQueryParam(q, "location") || hasQueryParam(q, "delete") {
		s.writeError(w, r, http.StatusNotImplemented, "NotImplemented", "subresource is not implemented on object key")
		return
	}

	// Route multipart subresources strictly so malformed method+subresource combos never fall through to object CRUD.
	if hasUploadsParam || uploadID != "" || partNumStr != "" {
		switch r.Method {
		case http.MethodPost:
			if hasUploadsParam && uploadID == "" && partNumStr == "" {
				userMeta, merr := extractUserMetadata(r.Header)
				if merr != nil {
					s.mapEngineError(w, r, merr)
					return
				}
				uid, err := s.engine.InitiateMultipartWithMeta(bucket, key, r.Header.Get("Content-Type"), userMeta)
				if err != nil {
					s.mapEngineError(w, r, err)
					return
				}
				s.writeXML(w, http.StatusOK, initiateMultipartUploadResult{
					Xmlns:    s3XMLNS,
					Bucket:   bucket,
					Key:      key,
					UploadID: uid,
				})
				return
			}
			if uploadID != "" && !hasUploadsParam && partNumStr == "" {
				s.handleCompleteMultipart(w, r, bucket, key, uploadID)
				return
			}
			s.writeError(w, r, http.StatusBadRequest, "InvalidRequest", "unsupported multipart POST parameters")
			return

		case http.MethodPut:
			if uploadID == "" || partNumStr == "" || hasUploadsParam {
				s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "UploadPart requires both uploadId and partNumber")
				return
			}
			pn, err := strconv.Atoi(partNumStr)
			if err != nil || pn < 1 || pn > 10000 {
				s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "partNumber must be an integer between 1 and 10000")
				return
			}
			// Check X-Amz-Copy-Source INSIDE the multipart branch so UploadPartCopy never overwrites the destination object!
			if copySrc := r.Header.Get("X-Amz-Copy-Source"); copySrc != "" {
				s.handleUploadPartCopy(w, r, principal, bucket, key, uploadID, pn, copySrc)
				return
			}
			body, ok := s.prepareVerifiedBody(w, r, streamCtx)
			if !ok {
				return
			}
			etag, err := s.engine.UploadPart(bucket, key, uploadID, pn, body)
			if err != nil {
				s.mapEngineError(w, r, err)
				return
			}
			w.Header().Set("ETag", fmt.Sprintf("%q", etag))
			w.WriteHeader(http.StatusOK)
			return

		case http.MethodGet:
			if uploadID != "" && !hasUploadsParam && partNumStr == "" {
				s.handleListParts(w, r, bucket, key, uploadID)
				return
			}
			s.writeError(w, r, http.StatusBadRequest, "InvalidRequest", "unsupported multipart GET parameters")
			return

		case http.MethodDelete:
			if uploadID != "" && !hasUploadsParam && partNumStr == "" {
				// Verify (bucket, key) ownership before aborting so a key scoped to bucket A cannot abort bucket B's upload!
				if _, err := s.engine.GetMultipartUpload(bucket, key, uploadID); err != nil {
					s.mapEngineError(w, r, err)
					return
				}
				if err := s.engine.AbortMultipart(uploadID); err != nil {
					s.mapEngineError(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			s.writeError(w, r, http.StatusBadRequest, "InvalidRequest", "unsupported multipart DELETE parameters")
			return

		default:
			s.writeError(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed on multipart upload")
			return
		}
	}

	switch r.Method {
	case http.MethodPost:
		s.writeError(w, r, http.StatusBadRequest, "InvalidRequest", "unsupported POST operation")

	case http.MethodPut:
		if copySrc := r.Header.Get("X-Amz-Copy-Source"); copySrc != "" {
			s.handleCopyObject(w, r, principal, bucket, key, copySrc)
			return
		}
		userMeta, merr := extractUserMetadata(r.Header)
		if merr != nil {
			s.mapEngineError(w, r, merr)
			return
		}
		body, ok := s.prepareVerifiedBody(w, r, streamCtx)
		if !ok {
			return
		}
		meta, err := s.engine.PutObjectWithOptions(r.Context(), bucket, key, engine.PutOptions{
			ContentType: r.Header.Get("Content-Type"),
			UserMeta:    userMeta,
		}, body)
		if err != nil {
			s.mapEngineError(w, r, err)
			return
		}
		w.Header().Set("ETag", fmt.Sprintf("%q", meta.ETag))
		w.WriteHeader(http.StatusOK)

	case http.MethodHead:
		meta, err := s.engine.HeadObject(bucket, key)
		if err != nil {
			s.mapEngineError(w, r, err)
			return
		}
		if status := checkConditionals(r, meta); status != 0 {
			setObjectHeaders(w, meta)
			if status == http.StatusNotModified {
				w.Header().Del("Content-Length")
			}
			w.WriteHeader(status)
			return
		}
		setObjectHeaders(w, meta)
		w.WriteHeader(http.StatusOK)

	case http.MethodGet:
		s.handleGetObject(w, r, bucket, key)

	case http.MethodDelete:
		if err := s.engine.DeleteObject(r.Context(), bucket, key); err != nil {
			if errors.Is(err, metadata.ErrObjectNotFound) {
				// S3 DeleteObject is idempotent
				w.WriteHeader(http.StatusNoContent)
				return
			}
			s.mapEngineError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) prepareVerifiedBody(w http.ResponseWriter, r *http.Request, streamCtx *StreamingSigContext) (io.Reader, bool) {
	body := io.Reader(r.Body)
	if s.maxObjectSize > 0 {
		body = http.MaxBytesReader(w, r.Body, s.maxObjectSize)
	}
	amzSHA := r.Header.Get("X-Amz-Content-Sha256")
	if strings.HasPrefix(amzSHA, "STREAMING-") ||
		strings.Contains(r.Header.Get("Content-Encoding"), "aws-chunked") {
		if isSignedStreamingPayload(amzSHA) && streamCtx == nil {
			s.writeError(w, r, http.StatusForbidden, "AccessDenied", "signed streaming payload requires header authentication")
			return nil, false
		}
		opts, oerr := chunkedOptionsFromHeaders(r.Header)
		if oerr != nil {
			s.mapEngineError(w, r, oerr)
			return nil, false
		}
		chunked, cerr := newAWSChunkedReader(body, streamCtx, opts)
		if cerr != nil {
			s.mapEngineError(w, r, cerr)
			return nil, false
		}
		return chunked, true
	}
	verifiedBody, verr := wrapPayloadVerifiers(body, r.Header)
	if verr != nil {
		s.mapEngineError(w, r, verr)
		return nil, false
	}
	return verifiedBody, true
}

func parseCopySource(copySrc string) (srcBucket, srcKey string, ok bool) {
	if qIdx := strings.IndexByte(copySrc, '?'); qIdx >= 0 {
		copySrc = copySrc[:qIdx]
	}
	rawSrc := strings.TrimPrefix(copySrc, "/")
	rawBucket, rawKey, cut := strings.Cut(rawSrc, "/")
	if !cut || rawBucket == "" || rawKey == "" {
		return "", "", false
	}
	b, err1 := url.PathUnescape(rawBucket)
	k, err2 := url.PathUnescape(rawKey)
	if err1 != nil || err2 != nil || b == "" || k == "" {
		return "", "", false
	}
	return b, k, true
}

func checkCopyConditionals(r *http.Request, meta metadata.ObjectMeta) bool {
	quotedETag := fmt.Sprintf("%q", meta.ETag)
	if im := strings.TrimSpace(r.Header.Get("X-Amz-Copy-Source-If-Match")); im != "" && im != "*" {
		if !etagListMatches(im, meta.ETag, quotedETag) {
			return false
		}
	}
	if inm := strings.TrimSpace(r.Header.Get("X-Amz-Copy-Source-If-None-Match")); inm != "" {
		if inm == "*" || etagListMatches(inm, meta.ETag, quotedETag) {
			return false
		}
	}
	if ums := strings.TrimSpace(r.Header.Get("X-Amz-Copy-Source-If-Unmodified-Since")); ums != "" {
		if t, err := http.ParseTime(ums); err == nil {
			if meta.LastModified.UTC().Truncate(time.Second).After(t.UTC()) {
				return false
			}
		}
	}
	if ims := strings.TrimSpace(r.Header.Get("X-Amz-Copy-Source-If-Modified-Since")); ims != "" {
		if t, err := http.ParseTime(ims); err == nil {
			if !meta.LastModified.UTC().Truncate(time.Second).After(t.UTC()) {
				return false
			}
		}
	}
	return true
}

func parseCopySourceRange(copyRange string, srcSize int64) (start, length int64, useRange bool, ok bool) {
	copyRange = strings.TrimSpace(copyRange)
	if copyRange == "" {
		return 0, 0, false, true
	}
	if !strings.HasPrefix(copyRange, "bytes=") {
		return 0, 0, false, false
	}
	spec := strings.TrimPrefix(copyRange, "bytes=")
	startStr, endStr, cut := strings.Cut(spec, "-")
	if !cut || startStr == "" || endStr == "" {
		return 0, 0, false, false
	}
	sOff, err1 := strconv.ParseInt(startStr, 10, 64)
	eOff, err2 := strconv.ParseInt(endStr, 10, 64)
	if err1 != nil || err2 != nil || sOff < 0 || eOff < sOff || eOff >= srcSize {
		return 0, 0, false, false
	}
	return sOff, eOff - sOff + 1, true, true
}

func (s *Server) handleUploadPartCopy(w http.ResponseWriter, r *http.Request, principal Credential, dstBucket, dstKey, uploadID string, partNumber int, copySrc string) {
	srcBucket, srcKey, ok := parseCopySource(copySrc)
	if !ok {
		s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "malformed X-Amz-Copy-Source")
		return
	}
	if !principal.CanRead(srcBucket) {
		s.writeError(w, r, http.StatusForbidden, "AccessDenied", "read access to copy source bucket denied")
		return
	}
	if _, err := s.engine.GetMultipartUpload(dstBucket, dstKey, uploadID); err != nil {
		s.mapEngineError(w, r, err)
		return
	}
	srcMeta, err := s.engine.HeadObject(srcBucket, srcKey)
	if err != nil {
		s.mapEngineError(w, r, err)
		return
	}
	if !checkCopyConditionals(r, srcMeta) {
		s.writeError(w, r, http.StatusPreconditionFailed, "PreconditionFailed", "at least one copy precondition specified did not hold")
		return
	}
	start, length, useRange, rangeOK := parseCopySourceRange(r.Header.Get("X-Amz-Copy-Source-Range"), srcMeta.Size)
	if !rangeOK {
		s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "X-Amz-Copy-Source-Range invalid or out of bounds")
		return
	}

	pr, pw := io.Pipe()
	go func() {
		var rerr error
		if useRange {
			_, rerr = s.engine.GetObjectRange(r.Context(), srcBucket, srcKey, start, length, pw)
		} else {
			_, rerr = s.engine.GetObject(r.Context(), srcBucket, srcKey, pw)
		}
		_ = pw.CloseWithError(rerr)
	}()

	etag, err := s.engine.UploadPart(dstBucket, dstKey, uploadID, partNumber, pr)
	_ = pr.Close()
	if err != nil {
		s.mapEngineError(w, r, err)
		return
	}
	s.writeXML(w, http.StatusOK, copyPartResult{
		Xmlns:        s3XMLNS,
		LastModified: time.Now().UTC().Format(time.RFC3339),
		ETag:         fmt.Sprintf("%q", etag),
	})
}

func (s *Server) handleCopyObject(w http.ResponseWriter, r *http.Request, principal Credential, dstBucket, dstKey, copySrc string) {
	srcBucket, srcKey, ok := parseCopySource(copySrc)
	if !ok {
		s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "malformed X-Amz-Copy-Source")
		return
	}
	if !principal.CanRead(srcBucket) {
		s.writeError(w, r, http.StatusForbidden, "AccessDenied", "read access to copy source bucket denied")
		return
	}

	directive := strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Amz-Metadata-Directive")))
	if directive == "" {
		directive = "COPY"
	}
	if directive != "COPY" && directive != "REPLACE" {
		s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "Unknown metadata directive")
		return
	}
	if srcBucket == dstBucket && srcKey == dstKey && directive != "REPLACE" && strings.TrimSpace(r.Header.Get("X-Amz-Copy-Source-Range")) == "" {
		s.writeError(w, r, http.StatusBadRequest, "InvalidRequest", "This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata")
		return
	}

	srcMeta, err := s.engine.HeadObject(srcBucket, srcKey)
	if err != nil {
		s.mapEngineError(w, r, err)
		return
	}
	if !checkCopyConditionals(r, srcMeta) {
		s.writeError(w, r, http.StatusPreconditionFailed, "PreconditionFailed", "at least one copy precondition specified did not hold")
		return
	}

	start, length, useRange, rangeOK := parseCopySourceRange(r.Header.Get("X-Amz-Copy-Source-Range"), srcMeta.Size)
	if !rangeOK {
		s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", "X-Amz-Copy-Source-Range invalid or out of bounds")
		return
	}

	ct := srcMeta.ContentType
	userMeta := srcMeta.UserMeta
	if directive == "REPLACE" {
		var merr error
		userMeta, merr = extractUserMetadata(r.Header)
		if merr != nil {
			s.mapEngineError(w, r, merr)
			return
		}
		ct = r.Header.Get("Content-Type")
	}

	// Stream source -> destination via io.Pipe with O(64 KiB) constant RAM
	pr, pw := io.Pipe()
	go func() {
		var rerr error
		if useRange {
			_, rerr = s.engine.GetObjectRange(r.Context(), srcBucket, srcKey, start, length, pw)
		} else {
			_, rerr = s.engine.GetObject(r.Context(), srcBucket, srcKey, pw)
		}
		_ = pw.CloseWithError(rerr)
	}()

	dstMeta, err := s.engine.PutObjectWithOptions(r.Context(), dstBucket, dstKey, engine.PutOptions{
		ContentType: ct,
		UserMeta:    userMeta,
	}, pr)
	_ = pr.Close()
	if err != nil {
		s.mapEngineError(w, r, err)
		return
	}
	s.writeXML(w, http.StatusOK, copyObjectResult{
		Xmlns:        s3XMLNS,
		LastModified: dstMeta.LastModified.UTC().Format(time.RFC3339),
		ETag:         fmt.Sprintf("%q", dstMeta.ETag),
	})
}

func checkConditionals(r *http.Request, meta metadata.ObjectMeta) int {
	quotedETag := fmt.Sprintf("%q", meta.ETag)
	if im := strings.TrimSpace(r.Header.Get("If-Match")); im != "" && im != "*" {
		if !etagListMatches(im, meta.ETag, quotedETag) {
			return http.StatusPreconditionFailed
		}
	}
	if ums := strings.TrimSpace(r.Header.Get("If-Unmodified-Since")); ums != "" {
		if t, err := http.ParseTime(ums); err == nil {
			if meta.LastModified.UTC().Truncate(time.Second).After(t.UTC()) {
				return http.StatusPreconditionFailed
			}
		}
	}
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm != "" {
		if inm == "*" || etagListMatches(inm, meta.ETag, quotedETag) {
			return http.StatusNotModified
		}
	} else if ims := strings.TrimSpace(r.Header.Get("If-Modified-Since")); ims != "" {
		if t, err := http.ParseTime(ims); err == nil {
			if !meta.LastModified.UTC().Truncate(time.Second).After(t.UTC()) {
				return http.StatusNotModified
			}
		}
	}
	return 0
}

func etagListMatches(hdr, rawETag, quotedETag string) bool {
	for _, token := range strings.Split(hdr, ",") {
		t := strings.TrimSpace(token)
		t = strings.TrimPrefix(t, "W/")
		if t == quotedETag || strings.Trim(t, "\"") == rawETag {
			return true
		}
	}
	return false
}

func ifRangeMatches(ifRange string, meta metadata.ObjectMeta) bool {
	ifRange = strings.TrimSpace(ifRange)
	if ifRange == "" {
		return true
	}
	if strings.HasPrefix(ifRange, "W/") {
		return false
	}
	if strings.HasPrefix(ifRange, "\"") {
		return ifRange == fmt.Sprintf("%q", meta.ETag)
	}
	t, err := http.ParseTime(ifRange)
	if err != nil {
		return false
	}
	return meta.LastModified.UTC().Truncate(time.Second).Equal(t.UTC().Truncate(time.Second))
}

func (s *Server) handleGetObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	meta, err := s.engine.HeadObject(bucket, key)
	if err != nil {
		s.mapEngineError(w, r, err)
		return
	}
	if status := checkConditionals(r, meta); status != 0 {
		if status == http.StatusNotModified {
			w.Header().Set("ETag", fmt.Sprintf("%q", meta.ETag))
			w.Header().Set("Last-Modified", meta.LastModified.UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusNotModified)
			return
		}
		s.writeError(w, r, status, "PreconditionFailed", "at least one precondition specified did not hold")
		return
	}

	if rangeHdr := r.Header.Get("Range"); strings.HasPrefix(rangeHdr, "bytes=") && ifRangeMatches(r.Header.Get("If-Range"), meta) {
		start, end, ok := parseByteRange(strings.TrimPrefix(rangeHdr, "bytes="), meta.Size)
		if !ok {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", meta.Size))
			s.writeError(w, r, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "requested range not satisfiable")
			return
		}
		length := end - start + 1
		setObjectHeaders(w, meta)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, meta.Size))
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		w.WriteHeader(http.StatusPartialContent)
		if _, err := s.engine.GetObjectRange(r.Context(), bucket, key, start, length, w); err != nil {
			s.logger.Error("s3 range stream error", "bucket", bucket, "key", key, "err", err)
		}
		return
	}

	setObjectHeaders(w, meta)
	w.WriteHeader(http.StatusOK)
	if _, err := s.engine.GetObject(r.Context(), bucket, key, w); err != nil {
		s.logger.Error("s3 stream error", "bucket", bucket, "key", key, "err", err)
	}
}

func (s *Server) handleCompleteMultipart(w http.ResponseWriter, r *http.Request, bucket, key, uploadID string) {
	var req completeMultipartUploadRequest
	if err := xml.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "MalformedXML", "invalid CompleteMultipartUpload XML")
		return
	}
	if len(req.Parts) == 0 {
		s.writeError(w, r, http.StatusBadRequest, "MalformedXML", "CompleteMultipartUpload requires at least one Part")
		return
	}
	parts := make([]engine.CompletedPart, 0, len(req.Parts))
	for _, p := range req.Parts {
		if strings.Trim(strings.TrimSpace(p.ETag), "\"") == "" {
			s.writeError(w, r, http.StatusBadRequest, "InvalidPart", "Part ETag must not be empty")
			return
		}
		parts = append(parts, engine.CompletedPart{
			PartNumber: p.PartNumber,
			ETag:       p.ETag,
		})
	}
	meta, err := s.engine.CompleteMultipartWithParts(r.Context(), bucket, key, uploadID, parts)
	if err != nil {
		s.mapEngineError(w, r, err)
		return
	}
	s.writeXML(w, http.StatusOK, completeMultipartUploadResult{
		Xmlns:    s3XMLNS,
		Location: fmt.Sprintf("/%s/%s", bucket, key),
		Bucket:   bucket,
		Key:      key,
		ETag:     fmt.Sprintf("%q", meta.ETag),
	})
}

func parseByteRange(spec string, total int64) (int64, int64, bool) {
	if total <= 0 || strings.Contains(spec, ",") {
		return 0, 0, false
	}
	startStr, endStr, ok := strings.Cut(spec, "-")
	if !ok {
		return 0, 0, false
	}
	var start, end int64
	var err error
	if startStr == "" {
		suffix, err := strconv.ParseInt(endStr, 10, 64)
		if err != nil || suffix <= 0 {
			return 0, 0, false
		}
		if suffix > total {
			suffix = total
		}
		return total - suffix, total - 1, true
	}
	start, err = strconv.ParseInt(startStr, 10, 64)
	if err != nil || start < 0 || start >= total {
		return 0, 0, false
	}
	if endStr == "" {
		end = total - 1
	} else {
		end, err = strconv.ParseInt(endStr, 10, 64)
		if err != nil || end < start {
			return 0, 0, false
		}
		if end >= total {
			end = total - 1
		}
	}
	return start, end, true
}

func setObjectHeaders(w http.ResponseWriter, meta metadata.ObjectMeta) {
	w.Header().Set("Content-Type", meta.ContentType)
	w.Header().Set("Content-Length", strconv.FormatInt(meta.Size, 10))
	w.Header().Set("ETag", fmt.Sprintf("%q", meta.ETag))
	w.Header().Set("Last-Modified", meta.LastModified.UTC().Format(http.TimeFormat))
	w.Header().Set("Accept-Ranges", "bytes")
	for k, v := range meta.UserMeta {
		// Emit exact lowercase x-amz-meta-<key> on the HTTP/1.1 wire like AWS S3 / MinIO so
		// botocore/boto3 (which strips the 11-byte prefix without lowercasing the suffix)
		// preserves exact lowercase user metadata keys instead of CanonicalMIMEHeaderKey title-case.
		w.Header()["x-amz-meta-"+strings.ToLower(k)] = []string{v}
	}
}

func (s *Server) mapEngineError(w http.ResponseWriter, r *http.Request, err error) {
	var maxBytesErr *http.MaxBytesError
	switch {
	case errors.As(err, &maxBytesErr):
		s.writeError(w, r, http.StatusRequestEntityTooLarge, "EntityTooLarge", "proposed upload exceeds maximum allowed object size")
	case errors.Is(err, errMetadataTooLarge):
		s.writeError(w, r, http.StatusBadRequest, "MetadataTooLarge", err.Error())
	case errors.Is(err, errInvalidMetadata):
		s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", err.Error())
	case errors.Is(err, ErrContentSHA256Mismatch):
		s.writeError(w, r, http.StatusBadRequest, "XAmzContentSHA256Mismatch", err.Error())
	case errors.Is(err, ErrBadDigest):
		s.writeError(w, r, http.StatusBadRequest, "BadDigest", err.Error())
	case errors.Is(err, ErrIncompleteBody):
		s.writeError(w, r, http.StatusBadRequest, "IncompleteBody", err.Error())
	case errors.Is(err, ErrInvalidChecksumAlgo):
		s.writeError(w, r, http.StatusBadRequest, "InvalidRequest", err.Error())
	case errors.Is(err, ErrChunkSignatureInvalid):
		s.writeError(w, r, http.StatusForbidden, "SignatureDoesNotMatch", err.Error())
	case errors.Is(err, engine.ErrInvalidPart):
		s.writeError(w, r, http.StatusBadRequest, "InvalidPart", err.Error())
	case errors.Is(err, engine.ErrInvalidPartOrder):
		s.writeError(w, r, http.StatusBadRequest, "InvalidPartOrder", err.Error())
	case errors.Is(err, metadata.ErrBucketExists):
		s.writeError(w, r, http.StatusConflict, "BucketAlreadyOwnedByYou", err.Error())
	case errors.Is(err, metadata.ErrBucketNotFound):
		s.writeError(w, r, http.StatusNotFound, "NoSuchBucket", err.Error())
	case errors.Is(err, metadata.ErrBucketNotEmpty):
		s.writeError(w, r, http.StatusConflict, "BucketNotEmpty", err.Error())
	case errors.Is(err, metadata.ErrInvalidBucketName):
		s.writeError(w, r, http.StatusBadRequest, "InvalidBucketName", err.Error())
	case errors.Is(err, metadata.ErrInvalidObjectKey):
		s.writeError(w, r, http.StatusBadRequest, "InvalidArgument", err.Error())
	case errors.Is(err, metadata.ErrObjectNotFound):
		s.writeError(w, r, http.StatusNotFound, "NoSuchKey", err.Error())
	case errors.Is(err, metadata.ErrUploadNotFound):
		s.writeError(w, r, http.StatusNotFound, "NoSuchUpload", err.Error())
	case errors.Is(err, quota.ErrDailyQuotaExceeded):
		s.writeError(w, r, http.StatusTooManyRequests, "SlowDown", err.Error())
	case errors.Is(err, engine.ErrStorageQuotaExceeded):
		s.writeError(w, r, http.StatusInsufficientStorage, "QuotaExceeded", err.Error())
	default:
		s.logger.Error("s3 internal error", "method", r.Method, "path", r.URL.Path, "err", err)
		s.writeError(w, r, http.StatusInternalServerError, "InternalError", "internal storage error")
	}
}

func (s *Server) writeXML(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(payload)
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	s.metrics.S3ErrorsTotal.Add(1)
	w.Header().Del("Content-Length")
	s.writeXML(w, status, xmlError{
		Code:      code,
		Message:   msg,
		Resource:  r.URL.Path,
		RequestID: w.Header().Get("x-amz-request-id"),
	})
}
