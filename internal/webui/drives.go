package webui

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/nbd"
)

type driveResponse struct {
	Name        string     `json:"name"`
	Bucket      string     `json:"bucket"`
	SizeBytes   int64      `json:"size_bytes"`
	UsedBytes   int64      `json:"used_bytes"`
	BlockSize   int64      `json:"block_size"`
	AllowedIPs  []string   `json:"allowed_ips"`
	ReadOnly    bool       `json:"readonly"`
	Notes       string     `json:"notes,omitempty"`
	State       string     `json:"state"`
	CreatedAt   time.Time  `json:"created_at"`
	Attached    bool       `json:"attached"`
	ClientIP    string     `json:"client_ip,omitempty"`
	ClientCount int        `json:"client_count"`
	AttachedAt  *time.Time `json:"attached_at,omitempty"`
}

func (s *Server) resolveNBDHostPort(r *http.Request) (string, string) {
	port := "10809"
	if s.cfg.NBDListenAddr != "" {
		if _, p, err := net.SplitHostPort(s.cfg.NBDListenAddr); err == nil && p != "" {
			port = p
		}
	}
	if h := strings.TrimSpace(s.cfg.NBDPublicHost); h != "" {
		return h, port
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return host, port
}

func (s *Server) handleListDrives(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	pool := s.eng.PoolSummary(ctx)
	drives := s.eng.ListVirtualDrives()
	var attMap map[string]nbd.AttachmentInfo
	if s.cfg.NBDServer != nil {
		attMap = s.cfg.NBDServer.AllAttachments()
	}

	out := make([]driveResponse, 0, len(drives))
	for _, d := range drives {
		ips := d.AllowedIPs
		if ips == nil {
			ips = []string{}
		}
		state := d.State
		if state == "" {
			state = metadata.DriveStateActive
		}
		item := driveResponse{
			Name:       d.Name,
			Bucket:     d.Bucket,
			SizeBytes:  d.SizeBytes,
			UsedBytes:  d.UsedBytes,
			BlockSize:  d.BlockSize,
			AllowedIPs: ips,
			ReadOnly:   d.ReadOnly,
			Notes:      d.Notes,
			State:      state,
			CreatedAt:  d.CreatedAt,
		}
		if att, ok := attMap[d.Name]; ok && att.Attached {
			item.Attached = true
			item.ClientIP = att.ClientIP
			item.ClientCount = att.ClientCount
			t := att.AttachedAt
			item.AttachedAt = &t
		}
		out = append(out, item)
	}

	host, port := s.resolveNBDHostPort(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"pool":        pool,
		"nbd_enabled": s.cfg.NBDEnabled,
		"nbd_host":    host,
		"nbd_port":    port,
		"drives":      out,
	})
}

func (s *Server) handleCreateDrive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string   `json:"name"`
		SizeBytes  int64    `json:"size_bytes"`
		AllowedIPs []string `json:"allowed_ips"`
		ReadOnly   bool     `json:"readonly"`
		Notes      string   `json:"notes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Notes) > 255 {
		writeErr(w, http.StatusBadRequest, "notes must be 255 characters or fewer")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	drv, err := s.eng.CreateVirtualDrive(ctx, req.Name, req.SizeBytes, s.cfg.NBDBlockSize, req.AllowedIPs, req.ReadOnly, req.Notes)
	if err != nil {
		switch {
		case errors.Is(err, metadata.ErrDriveExists), errors.Is(err, metadata.ErrBucketExists):
			writeErr(w, http.StatusConflict, "a virtual drive or bucket with that name already exists")
		case errors.Is(err, engine.ErrPoolCapacityExceeded):
			writeErr(w, http.StatusConflict, err.Error())
		case errors.Is(err, engine.ErrPoolQuotaUnavailable):
			writeErr(w, http.StatusServiceUnavailable, err.Error())
		case errors.Is(err, metadata.ErrInvalidDriveName), errors.Is(err, metadata.ErrInvalidDriveIP):
			writeErr(w, http.StatusBadRequest, err.Error())
		default:
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	s.audit(r, "drive.create", "name", drv.Name, "size_bytes", drv.SizeBytes, "readonly", drv.ReadOnly)
	writeJSON(w, http.StatusCreated, drv)
}

func (s *Server) handleUpdateDrive(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeErr(w, http.StatusBadRequest, "drive name is required")
		return
	}
	var req struct {
		SizeBytes  *int64   `json:"size_bytes,omitempty"`
		AllowedIPs []string `json:"allowed_ips,omitempty"`
		HasIPs     bool     `json:"has_ips,omitempty"`
		ReadOnly   *bool    `json:"readonly,omitempty"`
		Notes      *string  `json:"notes,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	cur, err := s.eng.GetVirtualDrive(name)
	if err != nil {
		if errors.Is(err, metadata.ErrDriveNotFound) {
			writeErr(w, http.StatusNotFound, "virtual drive not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if cur.State == metadata.DriveStateDeleting {
		writeErr(w, http.StatusConflict, "virtual drive is currently being deleted")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	if req.SizeBytes != nil && *req.SizeBytes != cur.SizeBytes {
		cur, err = s.eng.ResizeVirtualDrive(ctx, name, *req.SizeBytes)
		if err != nil {
			if errors.Is(err, engine.ErrPoolCapacityExceeded) {
				writeErr(w, http.StatusConflict, err.Error())
				return
			}
			if errors.Is(err, engine.ErrPoolQuotaUnavailable) {
				writeErr(w, http.StatusServiceUnavailable, err.Error())
				return
			}
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	if req.HasIPs || req.ReadOnly != nil || req.Notes != nil {
		ips := cur.AllowedIPs
		if req.HasIPs {
			ips = req.AllowedIPs
		}
		ro := cur.ReadOnly
		if req.ReadOnly != nil {
			ro = *req.ReadOnly
		}
		notes := cur.Notes
		if req.Notes != nil {
			if len(*req.Notes) > 255 {
				writeErr(w, http.StatusBadRequest, "notes must be 255 characters or fewer")
				return
			}
			notes = *req.Notes
		}
		cur, err = s.eng.UpdateVirtualDriveAccess(name, ips, ro, notes)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	s.audit(r, "drive.update", "name", cur.Name, "size_bytes", cur.SizeBytes, "readonly", cur.ReadOnly)
	writeJSON(w, http.StatusOK, cur)
}

func (s *Server) handleDetachDrive(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeErr(w, http.StatusBadRequest, "drive name is required")
		return
	}
	if _, err := s.eng.GetVirtualDrive(name); err != nil {
		if errors.Is(err, metadata.ErrDriveNotFound) {
			writeErr(w, http.StatusNotFound, "virtual drive not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var count int
	if s.cfg.NBDServer != nil {
		count = s.cfg.NBDServer.ForceDetach(name)
	}
	s.audit(r, "drive.detach", "name", name, "detached_clients", count)
	writeJSON(w, http.StatusOK, map[string]any{"detached_clients": count})
}

func (s *Server) handleDeleteDrive(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeErr(w, http.StatusBadRequest, "drive name is required")
		return
	}
	if s.cfg.NBDServer != nil && s.cfg.NBDServer.IsAttached(name) {
		writeErr(w, http.StatusConflict, "virtual drive is currently attached to a VM; detach it first")
		return
	}
	if err := s.eng.StartDriveDeletion(name); err != nil {
		if errors.Is(err, metadata.ErrDriveNotFound) {
			writeErr(w, http.StatusNotFound, "virtual drive not found")
			return
		}
		s.internalErr(w, r, "failed to start virtual drive deletion", err)
		return
	}
	s.audit(r, "drive.delete", "name", name, "async", true)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"deleting": true,
		"status":   metadata.DriveStateDeleting,
		"name":     name,
	})
}
