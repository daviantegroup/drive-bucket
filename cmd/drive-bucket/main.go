package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend"
	"github.com/daviantegroup/drive-bucket/internal/backend/gdrive"
	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/config"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/fusefs"
	"github.com/daviantegroup/drive-bucket/internal/kms"
	"github.com/daviantegroup/drive-bucket/internal/lockfile"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
	"github.com/daviantegroup/drive-bucket/internal/nbd"
	"github.com/daviantegroup/drive-bucket/internal/quota"
	"github.com/daviantegroup/drive-bucket/internal/s3"
	"github.com/daviantegroup/drive-bucket/internal/vault"
	"github.com/daviantegroup/drive-bucket/internal/vfs"
	"github.com/daviantegroup/drive-bucket/internal/volumeplugin"
	"github.com/daviantegroup/drive-bucket/internal/webui"
)

var (
	version = "0.1.0-dev"
	commit  = "local"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "init":
		err = runInit(os.Args[2:])
	case "serve":
		err = runServe(os.Args[2:])
	case "mount":
		err = runMount(os.Args[2:])
	case "nbd":
		err = runNBD(os.Args[2:])
	case "restore", "restore-catalog":
		err = runRestoreCatalog(os.Args[2:])
	case "rotate-key":
		err = runRotateKey(os.Args[2:])
	case "auth":
		err = runAuth(os.Args[2:])
	case "keygen":
		err = runKeygen(os.Args[2:])
	case "hash-password":
		err = runHashPassword(os.Args[2:])
	case "healthcheck":
		err = runHealthcheck(os.Args[2:])
	case "version":
		fmt.Printf("drive-bucket %s (%s)\n", version, commit)
		return
	default:
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: drive-bucket <command> [flags]")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Commands:")
	fmt.Fprintln(os.Stderr, "  init             One-command BYO setup wizard (keys, config.json, and Google Drive OAuth)")
	fmt.Fprintln(os.Stderr, "  serve            Start the encrypted S3 gateway, Podman VolumeDriver plugin, and metrics server")
	fmt.Fprintln(os.Stderr, "  mount            Mount a single encrypted bucket via native Linux FUSE3")
	fmt.Fprintln(os.Stderr, "  nbd              Expose a thin-provisioned encrypted block device (/dev/nbd0 via nbd-client; recommend mkfs.xfs -K)")
	fmt.Fprintln(os.Stderr, "  restore-catalog  Restore encrypted metadata catalog snapshot from Google Drive")
	fmt.Fprintln(os.Stderr, "  rotate-key       Re-encrypt all catalog objects under a new 256-bit master key")
	fmt.Fprintln(os.Stderr, "  auth             Run native Google Drive OAuth2 authorization flow")
	fmt.Fprintln(os.Stderr, "  keygen           Generate a 256-bit AES master key and S3 credentials")
	fmt.Fprintln(os.Stderr, "  hash-password    Generate a PBKDF2-SHA256 hash for DBKT_UI_PASS / ui.password")
	fmt.Fprintln(os.Stderr, "  healthcheck      Probe local /healthz endpoint (used by container HEALTHCHECK)")
	fmt.Fprintln(os.Stderr, "  version          Print version information")
}

func resolveGDriveCredsAndTokenPath(cfg config.Config) (cid, csec, credsFile, tokenPath string) {
	credsFile = filepath.Join(cfg.Storage.DataDir, "oauth-client.json")
	cid, csec = cfg.GDrive.ClientID, cfg.GDrive.ClientSecret
	if cid == "" || csec == "" {
		if fc, fs := webui.LoadClientCredsFile(credsFile); fc != "" && fs != "" {
			cid, csec = fc, fs
		}
	}
	tokenPath = cfg.GDrive.TokenPath
	// Seamless upgrade fallback if an existing deployment still holds its token at legacy paths.
	if tokenPath == "/var/lib/drive-bucket/data/gdrive-token.json" {
		if _, err := os.Stat(tokenPath); errors.Is(err, os.ErrNotExist) {
			if _, lerr := os.Stat("/etc/drive-bucket/gdrive-token.json"); lerr == nil {
				tokenPath = "/etc/drive-bucket/gdrive-token.json"
			}
		}
	}
	return cid, csec, credsFile, tokenPath
}

func newGDriveTokenSource(ctx context.Context, cfg config.Config, vc *vault.Client) (*gdrive.TokenSource, error) {
	cid, csec, _, tokenPath := resolveGDriveCredsAndTokenPath(cfg)
	var store gdrive.TokenPersistence = gdrive.FileTokenStore{Path: tokenPath}
	if cfg.Vault.Enabled && vc != nil {
		store = gdrive.VaultTokenStore{Client: vc, Path: cfg.Vault.TokenPath}
	}
	return gdrive.NewTokenSourceWithStore(ctx, cid, csec, store, nil)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to JSON configuration file (optional if DBKT_* env vars are set)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	loadCtx, loadCancel := context.WithTimeout(ctx, 20*time.Second)
	cfg, vc, err := config.LoadWithVault(loadCtx, *cfgPath)
	loadCancel()
	if err != nil {
		return err
	}
	if vc != nil {
		vc.StartAutoRenew(ctx)
		defer vc.Close()
	}

	logger := newLogger(cfg.LogLevel)
	slog.SetDefault(logger)
	warnInsecureConfigPermissions(logger, *cfgPath)

	// Hold an exclusive data-dir lock for the daemon lifetime so offline maintenance commands
	// (rotate-key, restore-catalog) refuse to run against a live catalog.
	releaseLock, err := lockfile.Acquire(cfg.Storage.DataDir, "serve")
	if err != nil {
		return err
	}
	defer releaseLock()
	if cfg.Vault.Enabled {
		logger.Info("hydrated secrets from HashiCorp Vault", "addr", cfg.Vault.Address, "mount", cfg.Vault.Mount, "secret_path", cfg.Vault.SecretPath)
		if strings.TrimSpace(os.Getenv("DBKT_MASTER_KEY_HEX")) != "" {
			logger.Warn("DBKT_MASTER_KEY_HEX environment variable overrides Vault secret master_key_hex; unset DBKT_MASTER_KEY_HEX to use Vault-managed master key")
		}
	}

	cipher, err := cfg.BuildCipher(vc)
	if err != nil {
		return err
	}
	logger.Info("encryption initialized",
		"kms_provider", cipher.Provider(),
		"active_key_id", cipher.ActiveKeyID(),
		"envelope_dbk2", cipher.IsEnvelopeMode(),
	)

	metaPath := filepath.Join(cfg.Storage.DataDir, "catalog.json")
	metaStore, err := metadata.Open(metaPath)
	if err != nil {
		return err
	}
	defer metaStore.Close()

	lruCache, err := cache.NewDiskLRU(cfg.Storage.CacheDir, cfg.Storage.CacheMaxBytes)
	if err != nil {
		return err
	}

	reg := metrics.New()
	reg.AuthToken = cfg.Metrics.AuthToken
	reg.AttachSQLiteHistory(metaStore)
	reg.StartSampler(ctx)
	lim := quota.New(cfg.Quota.MaxTPS, cfg.Quota.BurstTPS, cfg.Quota.DailyUploadBytes)
	lim.AttachStateStore(metaStore)
	reg.QuotaStatsFn = lim.DailyStats

	var store backend.BlobStore
	var driveAuth *webui.DriveAuth
	switch cfg.Storage.Backend {
	case "memory":
		store = memory.New()
		logger.Warn("running with in-memory backend (non-persistent remote blobs)")
	case "gdrive":
		cid, csec, credsFile, tokenPath := resolveGDriveCredsAndTokenPath(cfg)
		var tokenStore gdrive.TokenPersistence = gdrive.FileTokenStore{Path: tokenPath}
		if cfg.Vault.Enabled && vc != nil {
			tokenStore = gdrive.VaultTokenStore{Client: vc, Path: cfg.Vault.TokenPath}
		}

		var ts *gdrive.TokenSource
		if cfg.UI.Enabled {
			ts = gdrive.NewPendingTokenSource(ctx, cid, csec, tokenStore, nil)
		} else {
			ts, err = gdrive.NewTokenSourceWithStore(ctx, cid, csec, tokenStore, nil)
			if err != nil {
				return err
			}
		}
		gdClient := gdrive.NewClient(ts, lim, reg, cfg.GDrive.RootFolder, cfg.GDrive.ChunkSize)
		store = gdClient
		driveAuth = &webui.DriveAuth{
			TokenSource:   ts,
			RootFolder:    cfg.GDrive.RootFolder,
			CredsFilePath: credsFile,
			PingFn:        gdClient.Ping,
			QuotaFn:       gdClient.StorageQuota,
		}
		if cfg.Vault.Enabled && vc != nil {
			driveAuth.PersistCredsFn = func(pctx context.Context, id, sec string) error {
				return mergeVaultOAuthCreds(pctx, vc, cfg.Vault.SecretPath, id, sec)
			}
		}
	}

	if driveAuth == nil || driveAuth.TokenSource.HasToken() {
		pingCtx, pingCancel := context.WithTimeout(ctx, 15*time.Second)
		if err := store.Ping(pingCtx); err != nil {
			pingCancel()
			if cfg.UI.Enabled && cfg.Storage.Backend == "gdrive" {
				logger.Warn("Google Drive connectivity check failed on startup; re-authorize in the Web Console", "err", err)
			} else {
				return fmt.Errorf("backend connectivity check failed: %w", err)
			}
		} else {
			pingCancel()
		}
	} else {
		logger.Warn("Google Drive is not authorized yet; open the Web Console Settings tab to sign in with Google")
	}

	eng := engine.New(cipher, metaStore, lruCache, store, reg)
	eng.SetLogger(logger)
	if cfg.Storage.MaxStorageBytes > 0 {
		eng.SetMaxStorageBytes(cfg.Storage.MaxStorageBytes)
	} else if rawCap, ok, err := metaStore.GetConfigValue("storage_cap_bytes"); err == nil && ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(rawCap)), 10, 64); err == nil && n > 0 {
			eng.SetMaxStorageBytes(n)
		}
	}
	if cfg.Storage.WriteBack {
		eng.EnableWriteBack(cfg.Storage.WriteWorkers)
		logger.Info("async write-back enabled", "workers", cfg.Storage.WriteWorkers)
	}
	// Start engine background lifecycle with a detached context so SIGTERM drains HTTP/FUSE/NBD
	// frontends first before Engine.Drain/Close stops in-flight write-back uploads.
	eng.Start(context.Background())
	if backupInterval := cfg.Storage.CatalogBackupInterval.Duration(); backupInterval > 0 {
		go func() {
			ticker := time.NewTicker(backupInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if driveAuth != nil && !driveAuth.TokenSource.HasToken() {
						continue
					}
					bctx, bcancel := context.WithTimeout(ctx, 2*time.Minute)
					if err := eng.BackupCatalog(bctx); err != nil {
						logger.Warn("periodic catalog backup failed", "err", err)
					} else {
						reg.LastCatalogBackup.Store(time.Now().UTC().Unix())
						logger.Info("encrypted catalog snapshot backed up to remote")
					}
					bcancel()
				}
			}
		}()
	}

	// Background hourly bucket lifecycle TTL sweeper
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sctx, scancel := context.WithTimeout(ctx, 5*time.Minute)
				if n, err := eng.SweepExpired(sctx); err == nil && n > 0 {
					logger.Info("expired objects purged by bucket lifecycle TTL", "count", n)
				}
				scancel()
			}
		}
	}()

	auth := s3.NewAuthenticator(cfg.Security.S3AccessKey, cfg.Security.S3SecretKey, cfg.Server.Region)
	var extraCreds []s3.Credential
	for _, sc := range cfg.Security.S3Credentials {
		extraCreds = append(extraCreds, s3.Credential{
			Name:      sc.Name,
			AccessKey: sc.AccessKey,
			SecretKey: sc.SecretKey,
			Role:      sc.Role,
			Buckets:   sc.Buckets,
			Managed:   false,
		})
	}
	s3KeysPath := filepath.Join(cfg.Storage.DataDir, "s3-keys.enc")
	if managed, err := webui.LoadManagedS3KeysFromStore(metaStore, s3KeysPath, cipher); err != nil {
		logger.Warn("failed to load encrypted managed S3 keys", "err", err)
	} else {
		extraCreds = append(extraCreds, managed...)
	}
	if len(extraCreds) > 0 {
		auth.SetScopedCredentials(extraCreds)
		logger.Info("loaded scoped S3 credentials", "count", len(extraCreds))
	}

	s3Handler := s3.NewServer(eng, auth, reg, logger, cfg.Server.MaxObjectSize)

	s3Srv := &http.Server{
		Addr:              cfg.Server.ListenAddr,
		Handler:           s3Handler,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout.Duration(),
		IdleTimeout:       cfg.Server.IdleTimeout.Duration(),
	}
	if cfg.Server.TLS.Enabled() {
		s3Srv.TLSConfig = hardenedTLSConfig()
	}

	errCh := make(chan error, 6)
	var closers []io.Closer
	closeOpenedListeners := func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}

	s3Ln, err := listenOptionalTLS("tcp", cfg.Server.ListenAddr, cfg.Server.TLS)
	if err != nil {
		return fmt.Errorf("listen s3 %s: %w", cfg.Server.ListenAddr, err)
	}
	closers = append(closers, s3Ln)

	var pluginSrv *volumeplugin.Server
	var pluginHTTP *http.Server
	var pluginLn net.Listener
	if cfg.VolumePlugin.Enabled {
		pluginSrv, err = volumeplugin.New(eng, reg, volumeplugin.Config{
			MountRoot:     cfg.VolumePlugin.MountRoot,
			StatePath:     filepath.Join(cfg.Storage.DataDir, "volumes.json"),
			CapacityBytes: cfg.VolumePlugin.CapacityBytes,
			AllowOther:    cfg.VolumePlugin.AllowOther,
			Logger:        logger,
		})
		if err != nil {
			closeOpenedListeners()
			return err
		}
		ln, psrv, err := pluginSrv.ListenUnix(cfg.VolumePlugin.SocketPath)
		if err != nil {
			closeOpenedListeners()
			return err
		}
		pluginLn = ln
		pluginHTTP = psrv
		closers = append(closers, pluginLn)
	}

	var nbdSrv *nbd.MultiServer
	var nbdLn net.Listener
	var nbdDone chan struct{}
	if cfg.NBD.Enabled {
		nbdLn, err = net.Listen("tcp", cfg.NBD.ListenAddr)
		if err != nil {
			closeOpenedListeners()
			return fmt.Errorf("listen nbd %s: %w", cfg.NBD.ListenAddr, err)
		}
		closers = append(closers, nbdLn)
		nbdSrv = nbd.NewMultiServer(eng, logger)
	}

	var uiSrv *http.Server
	var uiLn net.Listener
	if cfg.UI.Enabled {
		var volLister webui.VolumeLister
		if pluginSrv != nil {
			volLister = pluginSrv
		}
		uiHandler, err := webui.New(eng, reg, webui.Config{
			Username:            cfg.UI.Username,
			Password:            cfg.UI.Password,
			Version:             version,
			Commit:              commit,
			Backend:             cfg.Storage.Backend,
			VaultEnabled:        cfg.Vault.Enabled,
			S3ListenAddr:        cfg.Server.ListenAddr,
			PublicS3URL:         cfg.UI.PublicS3URL,
			TrustProxy:          cfg.UI.TrustProxy,
			S3Region:            cfg.Server.Region,
			S3AccessKey:         cfg.Security.S3AccessKey,
			S3SecretKey:         cfg.Security.S3SecretKey,
			S3Auth:              auth,
			S3KeysPath:          s3KeysPath,
			S3TLSEnabled:        cfg.Server.TLS.Enabled(),
			UITLSEnabled:        cfg.UI.TLS.Enabled(),
			NBDEnabled:          cfg.NBD.Enabled,
			NBDListenAddr:       cfg.NBD.ListenAddr,
			NBDPublicHost:       cfg.NBD.PublicHost,
			NBDBlockSize:        cfg.NBD.BlockSize,
			NBDServer:           nbdSrv,
			VolumePluginEnabled: cfg.VolumePlugin.Enabled,
			VolumeLister:        volLister,
			DriveAuth:           driveAuth,
			MaxUploadBytes:      cfg.Server.MaxObjectSize,
			Logger:              logger,
		})
		if err != nil {
			closeOpenedListeners()
			return err
		}
		uiLn, err = listenOptionalTLS("tcp", cfg.UI.ListenAddr, cfg.UI.TLS)
		if err != nil {
			closeOpenedListeners()
			return fmt.Errorf("listen webui %s: %w", cfg.UI.ListenAddr, err)
		}
		closers = append(closers, uiLn)
		uiSrv = &http.Server{
			Addr:              cfg.UI.ListenAddr,
			Handler:           uiHandler,
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
	}

	var metricsSrv *http.Server
	var metricsLn net.Listener
	if cfg.Metrics.Enabled {
		metricsLn, err = net.Listen("tcp", cfg.Metrics.ListenAddr)
		if err != nil {
			closeOpenedListeners()
			return fmt.Errorf("listen metrics %s: %w", cfg.Metrics.ListenAddr, err)
		}
		closers = append(closers, metricsLn)
		metricsSrv = &http.Server{
			Addr:              cfg.Metrics.ListenAddr,
			Handler:           reg.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
	}

	// All configured listeners bound cleanly; start serving traffic.
	if pluginHTTP != nil {
		go func() {
			logger.Info("podman volume plugin listening", "socket", cfg.VolumePlugin.SocketPath, "mount_root", cfg.VolumePlugin.MountRoot)
			if err := pluginHTTP.Serve(pluginLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("volume plugin server: %w", err)
			}
		}()
	}
	if nbdSrv != nil {
		nbdDone = make(chan struct{})
		go func() {
			defer close(nbdDone)
			logger.Info("virtual drive NBD pool server listening", "addr", cfg.NBD.ListenAddr, "block_size", cfg.NBD.BlockSize)
			if err := nbdSrv.Serve(ctx, nbdLn); err != nil {
				errCh <- fmt.Errorf("nbd pool server: %w", err)
			}
		}()
	}
	if uiSrv != nil {
		go func() {
			logger.Info("web console listening", "addr", cfg.UI.ListenAddr, "tls", cfg.UI.TLS.Enabled())
			if err := uiSrv.Serve(uiLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("web console server: %w", err)
			}
		}()
	}
	go func() {
		logger.Info("s3 gateway listening", "addr", cfg.Server.ListenAddr, "backend", cfg.Storage.Backend, "tls", cfg.Server.TLS.Enabled())
		if err := s3Srv.Serve(s3Ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("s3 server: %w", err)
		}
	}()
	if metricsSrv != nil {
		go func() {
			logger.Info("metrics server listening", "addr", cfg.Metrics.ListenAddr, "auth", cfg.Metrics.AuthToken != "")
			if cfg.Metrics.AuthToken == "" && !isLoopbackListenAddr(cfg.Metrics.ListenAddr) {
				logger.Warn("/metrics is reachable beyond localhost without authentication; set DBKT_METRICS_TOKEN (healthz/readyz remain open for probes)",
					"addr", cfg.Metrics.ListenAddr)
			}
			if err := metricsSrv.Serve(metricsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("metrics server: %w", err)
			}
		}()
	}

	var fatalErr error
	select {
	case fatalErr = <-errCh:
		logger.Error("listener failed; initiating shutdown", "err", fatalErr)
		stop()
	case <-ctx.Done():
		logger.Info("shutdown signal received; draining connections")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = s3Srv.Shutdown(shutdownCtx)
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(shutdownCtx)
	}
	if uiSrv != nil {
		_ = uiSrv.Shutdown(shutdownCtx)
	}
	if pluginHTTP != nil {
		_ = pluginHTTP.Shutdown(shutdownCtx)
	}
	if pluginSrv != nil {
		pluginSrv.UnmountAll()
	}
	if nbdDone != nil {
		select {
		case <-nbdDone:
		case <-shutdownCtx.Done():
		}
	}
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 20*time.Second)
	_ = eng.Drain(drainCtx)
	drainCancel()
	eng.Close()
	reg.SaveHistory()
	if err := eng.BackupCatalog(shutdownCtx); err != nil {
		logger.Warn("final catalog snapshot backup skipped", "err", err)
	}
	if fatalErr != nil {
		return fatalErr
	}
	logger.Info("drive-bucket stopped cleanly")
	return nil
}

func runRestoreCatalog(args []string) error {
	fs := flag.NewFlagSet("restore-catalog", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to JSON configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cfg, vc, err := config.LoadWithVault(ctx, *cfgPath)
	if err != nil {
		return err
	}
	release, err := lockfile.Acquire(cfg.Storage.DataDir, "restore-catalog")
	if err != nil {
		return err
	}
	defer release()
	logger := newLogger(cfg.LogLevel)
	cipher, err := cfg.BuildCipher(vc)
	if err != nil {
		return err
	}
	logger.Info("encryption initialized",
		"kms_provider", cipher.Provider(),
		"active_key_id", cipher.ActiveKeyID(),
		"envelope_dbk2", cipher.IsEnvelopeMode(),
	)
	metaStore, err := metadata.Open(filepath.Join(cfg.Storage.DataDir, "catalog.json"))
	if err != nil {
		return err
	}
	defer metaStore.Close()
	lruCache, err := cache.NewDiskLRU(cfg.Storage.CacheDir, cfg.Storage.CacheMaxBytes)
	if err != nil {
		return err
	}
	reg := metrics.New()
	lim := quota.New(cfg.Quota.MaxTPS, cfg.Quota.BurstTPS, cfg.Quota.DailyUploadBytes)
	lim.AttachStateStore(metaStore)
	ts, err := newGDriveTokenSource(ctx, cfg, vc)
	if err != nil {
		return err
	}
	store := gdrive.NewClient(ts, lim, reg, cfg.GDrive.RootFolder, cfg.GDrive.ChunkSize)
	eng := engine.New(cipher, metaStore, lruCache, store, reg)

	if err := eng.RestoreCatalog(ctx); err != nil {
		return err
	}
	fmt.Printf("Restored encrypted catalog snapshot to %s (%d buckets)\n",
		filepath.Join(cfg.Storage.DataDir, "catalog.json"), len(eng.ListBuckets()))
	return nil
}

// runRotateKey re-encrypts every encrypted object under a new key. It is designed to be safe to
// interrupt and re-run: the new key is attached as an extra decryption key, so objects already
// rotated by a previous partial run stay readable. All operator instructions (key ID, config to
// change afterwards, how to recover) are printed BEFORE any data is touched.
func runRotateKey(args []string) error {
	fs := flag.NewFlagSet("rotate-key", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to JSON configuration file")
	newKeyHex := fs.String("new-master-key-hex", "", "New 64-character hex AES-256 master key (required for local KMS)")
	newKeyID := fs.String("new-key-id", "", "Key ID for the new key (required when the current cipher uses DBK2 envelope mode)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Hour)
	defer cancel()
	cfg, vc, err := config.LoadWithVault(ctx, *cfgPath)
	if err != nil {
		return err
	}
	if vc != nil {
		vc.StartAutoRenew(ctx)
		defer vc.Close()
	}

	release, err := lockfile.Acquire(cfg.Storage.DataDir, "rotate-key")
	if err != nil {
		return err
	}
	defer release()

	currentCipher, err := cfg.BuildCipher(vc)
	if err != nil {
		return err
	}
	oldKeyID := currentCipher.ActiveKeyID()

	kmsProv := strings.ToLower(strings.TrimSpace(cfg.KMS.Provider))
	var (
		newCipher *crypto.Cipher
		readCfg   = cfg // config used to build the decrypting cipher (old key + new key)
		kid       = strings.TrimSpace(*newKeyID)
		envelope  bool
	)
	switch kmsProv {
	case "", "local":
		newHex := strings.ToLower(strings.TrimSpace(*newKeyHex))
		newKey, err := hex.DecodeString(newHex)
		if err != nil || len(newKey) != 32 {
			return errors.New("-new-master-key-hex must be a valid 64-character hex string (32 bytes)")
		}
		defer crypto.ZeroBytes(newKey)
		if newHex == strings.ToLower(strings.TrimSpace(cfg.Security.MasterKeyHex)) {
			return errors.New("-new-master-key-hex is identical to the current master key")
		}
		envelope = currentCipher.IsEnvelopeMode() || kid != ""
		if envelope {
			if kid == "" {
				return fmt.Errorf("current cipher uses DBK2 envelope mode (active_key_id=%q); pass -new-key-id so the new key ID is known before rotation starts", oldKeyID)
			}
			if kid == oldKeyID {
				return fmt.Errorf("-new-key-id %q must differ from the current active key ID", kid)
			}
			kr, err := kms.NewLocalKeyring(kid, newKey, nil)
			if err != nil {
				return err
			}
			if newCipher, err = crypto.NewWithKMS(kr); err != nil {
				return err
			}
		} else {
			if newCipher, err = crypto.New(newKey); err != nil {
				return err
			}
		}
		// Attach the new key for decryption so an interrupted run can simply be re-run.
		if kid != "" {
			if existingHex, exists := cfg.KMS.PreviousMasterKeys[kid]; exists && !strings.EqualFold(strings.TrimSpace(existingHex), newHex) {
				return fmt.Errorf("-new-key-id %q already exists in kms.previous_master_keys with different key material", kid)
			}
		}
		label := kid
		if label == "" {
			label = "__rotation_target__"
			for i := 1; ; i++ {
				if _, taken := cfg.KMS.PreviousMasterKeys[label]; !taken {
					break
				}
				label = fmt.Sprintf("__rotation_target_%d__", i)
			}
		}
		prev := make(map[string]string, len(cfg.KMS.PreviousMasterKeys)+1)
		for k, v := range cfg.KMS.PreviousMasterKeys {
			prev[k] = v
		}
		prev[label] = newHex
		readCfg.KMS.PreviousMasterKeys = prev
		if readCfg.KMS.ActiveKeyID == "" && currentCipher.IsEnvelopeMode() {
			readCfg.KMS.ActiveKeyID = oldKeyID
		}
	case "vault-transit", "oci-kms":
		// Remote KMS: re-encrypt so every DEK is wrapped by the provider's current key version.
		newCipher = currentCipher
		envelope = true
		kid = currentCipher.ActiveKeyID()
	default:
		return fmt.Errorf("unsupported kms.provider %q", cfg.KMS.Provider)
	}

	readCipher, err := readCfg.BuildCipher(vc)
	if err != nil {
		return fmt.Errorf("build decrypting cipher: %w", err)
	}

	fmt.Println("drive-bucket key rotation plan")
	fmt.Println("==============================")
	fmt.Printf("  KMS provider        : %s\n", firstNonEmpty(kmsProv, "local"))
	fmt.Printf("  Current key ID      : %s (envelope_dbk2=%v)\n", oldKeyID, currentCipher.IsEnvelopeMode())
	fmt.Printf("  New key ID          : %s (envelope_dbk2=%v)\n", firstNonEmpty(kid, "(DBK1 single key)"), envelope)
	fmt.Println("")
	fmt.Println("After this command reports success, update your configuration BEFORE restarting:")
	if kmsProv == "" || kmsProv == "local" {
		fmt.Println("  1. Set security.master_key_hex / DBKT_MASTER_KEY_HEX (or Vault master_key_hex) to the value passed via -new-master-key-hex.")
		if envelope {
			fmt.Printf("  2. Set kms.active_key_id / DBKT_KMS_ACTIVE_KEY_ID to %q.\n", kid)
			fmt.Printf("  3. Keep the old key as kms.previous_master_keys[%q] until you have verified reads.\n", oldKeyID)
		} else {
			fmt.Println("  2. Optionally keep the old key in kms.previous_master_keys until you have verified reads.")
		}
		fmt.Println("If this command is interrupted, simply re-run it with the same flags: objects already")
		fmt.Println("rotated are readable via the new key, which is attached for decryption during rotation.")
	} else {
		fmt.Println("  No config change is required; all DEKs are re-wrapped by the current remote KMS key version.")
	}
	fmt.Println("")

	metaStore, err := metadata.Open(filepath.Join(cfg.Storage.DataDir, "catalog.json"))
	if err != nil {
		return err
	}
	defer metaStore.Close()
	lruCache, err := cache.NewDiskLRU(cfg.Storage.CacheDir, cfg.Storage.CacheMaxBytes)
	if err != nil {
		return err
	}
	reg := metrics.New()
	lim := quota.New(cfg.Quota.MaxTPS, cfg.Quota.BurstTPS, cfg.Quota.DailyUploadBytes)
	lim.AttachStateStore(metaStore)
	var store backend.BlobStore
	switch cfg.Storage.Backend {
	case "memory":
		store = memory.New()
	default:
		ts, err := newGDriveTokenSource(ctx, cfg, vc)
		if err != nil {
			return err
		}
		store = gdrive.NewClient(ts, lim, reg, cfg.GDrive.RootFolder, cfg.GDrive.ChunkSize)
	}

	// Load managed S3 keys with the decrypting cipher before rotation so they can be re-wrapped.
	s3KeysPath := filepath.Join(cfg.Storage.DataDir, "s3-keys.enc")
	managedKeys, err := webui.LoadManagedS3KeysFromStore(metaStore, s3KeysPath, readCipher)
	if err != nil {
		return fmt.Errorf("load managed S3 keys for re-wrapping: %w", err)
	}

	eng := engine.New(readCipher, metaStore, lruCache, store, reg)
	count, err := eng.RotateMasterKey(ctx, newCipher)
	if err != nil {
		return fmt.Errorf("rotation stopped after %d objects (re-run the same command to resume): %w", count, err)
	}
	if len(managedKeys) > 0 {
		if err := webui.SaveManagedS3KeysToStore(metaStore, s3KeysPath, newCipher, managedKeys); err != nil {
			return fmt.Errorf("objects rotated, but re-wrapping %d managed S3 keys failed (re-run to retry): %w", len(managedKeys), err)
		}
	}
	if err := eng.BackupCatalog(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to update remote catalog snapshot: %v\n", err)
	}
	fmt.Printf("Rotation complete: %d objects re-encrypted, %d managed S3 keys re-wrapped (active_key_id=%s).\n",
		count, len(managedKeys), firstNonEmpty(newCipher.ActiveKeyID(), "local-v1"))
	fmt.Println("Apply the configuration changes listed above before restarting drive-bucket serve.")
	return nil
}

func runMount(args []string) error {
	fs := flag.NewFlagSet("mount", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to JSON configuration file")
	bucket := fs.String("bucket", "", "Encrypted bucket name to mount")
	mountPoint := fs.String("mountpoint", "", "Target Linux directory for FUSE3 mount")
	readOnly := fs.Bool("readonly", false, "Mount filesystem read-only")
	allowOther := fs.Bool("allow-other", true, "Pass allow_other to fusermount3")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bucket == "" || *mountPoint == "" {
		return errors.New("both -bucket and -mountpoint are required")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, vc, err := config.LoadWithVault(ctx, *cfgPath)
	if err != nil {
		return err
	}
	if vc != nil {
		vc.StartAutoRenew(ctx)
		defer vc.Close()
	}
	release, err := lockfile.Acquire(cfg.Storage.DataDir, "mount")
	if err != nil {
		return err
	}
	defer release()
	logger := newLogger(cfg.LogLevel)
	cipher, err := cfg.BuildCipher(vc)
	if err != nil {
		return err
	}
	logger.Info("encryption initialized",
		"kms_provider", cipher.Provider(),
		"active_key_id", cipher.ActiveKeyID(),
		"envelope_dbk2", cipher.IsEnvelopeMode(),
	)
	metaStore, err := metadata.Open(filepath.Join(cfg.Storage.DataDir, "catalog.json"))
	if err != nil {
		return err
	}
	defer metaStore.Close()
	lruCache, err := cache.NewDiskLRU(cfg.Storage.CacheDir, cfg.Storage.CacheMaxBytes)
	if err != nil {
		return err
	}
	reg := metrics.New()
	lim := quota.New(cfg.Quota.MaxTPS, cfg.Quota.BurstTPS, cfg.Quota.DailyUploadBytes)
	lim.AttachStateStore(metaStore)

	var store backend.BlobStore
	switch cfg.Storage.Backend {
	case "memory":
		store = memory.New()
	case "gdrive":
		ts, err := newGDriveTokenSource(ctx, cfg, vc)
		if err != nil {
			return err
		}
		store = gdrive.NewClient(ts, lim, reg, cfg.GDrive.RootFolder, cfg.GDrive.ChunkSize)
	}

	eng := engine.New(cipher, metaStore, lruCache, store, reg)
	eng.SetLogger(logger)
	if cfg.Storage.WriteBack {
		eng.EnableWriteBack(cfg.Storage.WriteWorkers)
		eng.Start(context.Background())
	}
	defer func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 20*time.Second)
		_ = eng.Drain(dctx)
		dcancel()
		eng.Close()
	}()
	v, err := vfs.New(eng, *bucket, *readOnly, cfg.VolumePlugin.CapacityBytes)
	if err != nil {
		return err
	}
	defer v.Close()

	handle, err := fusefs.Mount(ctx, v, fusefs.Options{
		MountPoint: *mountPoint,
		VolumeName: *bucket,
		AllowOther: *allowOther,
		ReadOnly:   *readOnly,
		Logger:     logger,
	})
	if err != nil {
		return err
	}
	logger.Info("mounted encrypted bucket via FUSE3", "bucket", *bucket, "mountpoint", *mountPoint)
	<-handle.Done()
	v.Close()
	return nil
}

func runNBD(args []string) error {
	fs := flag.NewFlagSet("nbd", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to JSON configuration file")
	bucket := fs.String("bucket", "nbd-disk0", "Encrypted bucket backing the virtual block device")
	sizeGB := fs.Int64("size-gb", 0, "Thin-provisioned virtual disk size in GiB (0 = auto-detect from Google Drive quota)")
	blockSize := fs.Int64("block-size", nbd.DefaultBlockSize, "Encrypted cloud block size in bytes (default 4 MiB)")
	readOnly := fs.Bool("readonly", false, "Expose block device read-only")
	socketPath := fs.String("socket", "", "Unix socket path for nbd-client (e.g. /run/drive-bucket/nbd.sock)")
	listenAddr := fs.String("listen", "127.0.0.1:10809", "TCP listen address if -socket is empty")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, vc, err := config.LoadWithVault(ctx, *cfgPath)
	if err != nil {
		return err
	}
	if vc != nil {
		vc.StartAutoRenew(ctx)
		defer vc.Close()
	}
	release, err := lockfile.Acquire(cfg.Storage.DataDir, "nbd")
	if err != nil {
		return err
	}
	defer release()
	logger := newLogger(cfg.LogLevel)
	cipher, err := cfg.BuildCipher(vc)
	if err != nil {
		return err
	}
	logger.Info("encryption initialized",
		"kms_provider", cipher.Provider(),
		"active_key_id", cipher.ActiveKeyID(),
		"envelope_dbk2", cipher.IsEnvelopeMode(),
	)
	metaStore, err := metadata.Open(filepath.Join(cfg.Storage.DataDir, "catalog.json"))
	if err != nil {
		return err
	}
	defer metaStore.Close()
	lruCache, err := cache.NewDiskLRU(cfg.Storage.CacheDir, cfg.Storage.CacheMaxBytes)
	if err != nil {
		return err
	}
	reg := metrics.New()
	lim := quota.New(cfg.Quota.MaxTPS, cfg.Quota.BurstTPS, cfg.Quota.DailyUploadBytes)
	lim.AttachStateStore(metaStore)

	var store backend.BlobStore
	switch cfg.Storage.Backend {
	case "memory":
		store = memory.New()
	case "gdrive":
		ts, err := newGDriveTokenSource(ctx, cfg, vc)
		if err != nil {
			return err
		}
		store = gdrive.NewClient(ts, lim, reg, cfg.GDrive.RootFolder, cfg.GDrive.ChunkSize)
	}

	eng := engine.New(cipher, metaStore, lruCache, store, reg)
	eng.SetLogger(logger)
	if cfg.Storage.MaxStorageBytes > 0 {
		eng.SetMaxStorageBytes(cfg.Storage.MaxStorageBytes)
	} else if rawCap, ok, err := metaStore.GetConfigValue("storage_cap_bytes"); err == nil && ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(rawCap)), 10, 64); err == nil && n > 0 {
			eng.SetMaxStorageBytes(n)
		}
	}
	if cfg.Storage.WriteBack {
		eng.EnableWriteBack(cfg.Storage.WriteWorkers)
		eng.Start(context.Background())
	}
	defer func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 20*time.Second)
		_ = eng.Drain(dctx)
		dcancel()
		eng.Close()
		bctx, bcancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = eng.BackupCatalog(bctx)
		bcancel()
	}()

	diskBytes := *sizeGB * 1024 * 1024 * 1024
	if diskBytes <= 0 {
		if total, _, ok := eng.StorageQuota(ctx); ok && total > 0 {
			diskBytes = int64(total)
		} else {
			diskBytes = 1024 * 1024 * 1024 * 1024 // 1 TiB fallback for memory backend
		}
	}
	bs, err := nbd.NewBlockStore(eng, *bucket, diskBytes, *blockSize)
	if err != nil {
		return err
	}
	srv := nbd.NewServerWithOptions(bs, logger, *readOnly)

	var ln net.Listener
	if *socketPath != "" {
		ln, err = nbd.ListenUnix(*socketPath)
		if err != nil {
			return err
		}
		logger.Info("nbd block device listening on unix socket", "socket", *socketPath, "bucket", *bucket, "size_gib", *sizeGB)
	} else {
		ln, err = net.Listen("tcp", *listenAddr)
		if err != nil {
			return err
		}
		logger.Info("nbd block device listening on tcp", "addr", *listenAddr, "bucket", *bucket, "size_gib", *sizeGB)
	}
	return srv.Serve(ctx, ln)
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	credsFile := fs.String("credentials", "", "Path to Google Cloud Console client_secret.json (Desktop app)")
	clientID := fs.String("client-id", os.Getenv("DBKT_GDRIVE_CLIENT_ID"), "Google Cloud OAuth2 Client ID")
	clientSecret := fs.String("client-secret", os.Getenv("DBKT_GDRIVE_CLIENT_SECRET"), "Google Cloud OAuth2 Client Secret")
	listenAddr := fs.String("listen", "127.0.0.1:8765", "Local OAuth callback address")
	skipAuth := fs.Bool("skip-auth", false, "Generate keys and config without running interactive OAuth")
	useVault := fs.Bool("vault", false, "Store all sensitive secrets & OAuth token directly in HashiCorp Vault (zero secrets on disk)")
	vaultAddr := fs.String("vault-addr", firstNonEmpty(os.Getenv("DBKT_VAULT_ADDR"), os.Getenv("VAULT_ADDR")), "HashiCorp Vault address")
	vaultMount := fs.String("vault-mount", "secret", "HashiCorp Vault KV v2 mount")
	vaultSecretPath := fs.String("vault-secret-path", "drive-bucket/config", "Vault KV v2 path for keys & client credentials")
	vaultTokenPath := fs.String("vault-token-path", "drive-bucket/oauth", "Vault KV v2 path for auto-refreshing OAuth token")
	forceVault := fs.Bool("force", false, "Overwrite existing secrets in Vault when -vault is set")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cid, csec, err := resolveOAuthCreds(*credsFile, *clientID, *clientSecret)
	if err != nil {
		return err
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfgDir := filepath.Join(home, ".config", "drive-bucket")
	dataDir := filepath.Join(home, ".local", "share", "drive-bucket", "data")
	mountRoot := filepath.Join(home, ".local", "share", "drive-bucket", "mounts")
	cacheDir := filepath.Join(home, ".cache", "drive-bucket")
	for _, d := range []string{cfgDir, dataDir, mountRoot, cacheDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}

	masterKey, err := crypto.GenerateMasterKey()
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(masterKey)
	akBytes := make([]byte, 12)
	skBytes := make([]byte, 24)
	_, _ = rand.Read(akBytes)
	_, _ = rand.Read(skBytes)
	masterHex := hex.EncodeToString(masterKey)
	s3AK := "DBKT_" + hex.EncodeToString(akBytes)
	s3SK := hex.EncodeToString(skBytes)

	var tokenStore gdrive.TokenPersistence
	tokenPath := filepath.Join(dataDir, "gdrive-token.json")
	var vc *vault.Client

	if *useVault {
		vc, err = vault.New(vault.Config{
			Address:    *vaultAddr,
			Namespace:  firstNonEmpty(os.Getenv("DBKT_VAULT_NAMESPACE"), os.Getenv("VAULT_NAMESPACE")),
			Mount:      *vaultMount,
			Token:      firstNonEmpty(os.Getenv("DBKT_VAULT_TOKEN"), os.Getenv("VAULT_TOKEN")),
			RoleID:     os.Getenv("DBKT_VAULT_ROLE_ID"),
			SecretID:   os.Getenv("DBKT_VAULT_SECRET_ID"),
			CACertPath: firstNonEmpty(os.Getenv("DBKT_VAULT_CACERT"), os.Getenv("VAULT_CACERT")),
		})
		if err != nil {
			return fmt.Errorf("vault init: %w", err)
		}
		vctx, vcancel := context.WithTimeout(context.Background(), 20*time.Second)
		err = writeInitVaultSecrets(vctx, vc, *vaultSecretPath, map[string]string{
			"master_key_hex":       masterHex,
			"s3_access_key":        s3AK,
			"s3_secret_key":        s3SK,
			"gdrive_client_id":     cid,
			"gdrive_client_secret": csec,
		}, *forceVault)
		vcancel()
		if err != nil {
			return fmt.Errorf("write secrets to vault: %w", err)
		}
		fmt.Printf("Stored master key, S3 keys, and Google OAuth client directly in Vault (%s/data/%s) — zero secrets written to disk.\n", *vaultMount, *vaultSecretPath)
		tokenStore = gdrive.VaultTokenStore{Client: vc, Path: *vaultTokenPath}
	} else {
		secretsPath := filepath.Join(cfgDir, "secrets.env")
		if _, err := os.Stat(secretsPath); errors.Is(err, os.ErrNotExist) {
			envContent := fmt.Sprintf(
				"# Generated by drive-bucket init — BACK UP DBKT_MASTER_KEY_HEX IN YOUR PASSWORD MANAGER!\n"+
					"DBKT_MASTER_KEY_HEX=%s\n"+
					"DBKT_S3_ACCESS_KEY=%s\n"+
					"DBKT_S3_SECRET_KEY=%s\n"+
					"DBKT_GDRIVE_CLIENT_ID=%s\n"+
					"DBKT_GDRIVE_CLIENT_SECRET=%s\n",
				masterHex, s3AK, s3SK, cid, csec,
			)
			if err := os.WriteFile(secretsPath, []byte(envContent), 0o600); err != nil {
				return err
			}
			fmt.Printf("Created %s (0600) with freshly generated AES-256 master key and S3 credentials.\n", secretsPath)
		} else {
			fmt.Printf("Keeping existing %s\n", secretsPath)
		}
		tokenStore = gdrive.FileTokenStore{Path: tokenPath}
	}

	cfgPath := filepath.Join(cfgDir, "config.json")
	if _, err := os.Stat(cfgPath); errors.Is(err, os.ErrNotExist) {
		cfg := config.Default()
		cfg.Storage.DataDir = dataDir
		cfg.Storage.CacheDir = cacheDir
		cfg.GDrive.TokenPath = tokenPath
		cfg.VolumePlugin.Enabled = true
		cfg.VolumePlugin.MountRoot = mountRoot
		if *useVault {
			cfg.Vault.Enabled = true
			cfg.Vault.Address = *vaultAddr
			cfg.Vault.Mount = *vaultMount
			cfg.Vault.SecretPath = *vaultSecretPath
			cfg.Vault.TokenPath = *vaultTokenPath
		}
		if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); runtimeDir != "" {
			cfg.VolumePlugin.SocketPath = filepath.Join(runtimeDir, "drive-bucket", "plugin.sock")
		}
		raw, _ := json.MarshalIndent(cfg, "", "  ")
		if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
			return err
		}
		fmt.Printf("Created %s (0600)\n", cfgPath)
	} else {
		fmt.Printf("Keeping existing %s\n", cfgPath)
	}

	if !*skipAuth {
		if err := performOAuthFlow(cid, csec, tokenStore, *listenAddr); err != nil {
			return err
		}
	}

	fmt.Println("\nSetup complete! Next steps on Ubuntu 26+:")
	if *useVault {
		fmt.Println("  1. Provide AppRole credentials (DBKT_VAULT_ROLE_ID + DBKT_VAULT_SECRET_ID) to drive-bucket-daemon.service.")
	} else {
		fmt.Println("  1. Back up ~/.config/drive-bucket/secrets.env (losing DBKT_MASTER_KEY_HEX makes data unrecoverable).")
	}
	fmt.Println("  2. Register plugin in ~/.config/containers/containers.conf:")
	fmt.Printf("       [engine.volume_plugins]\n       drive-bucket = \"/run/user/%d/drive-bucket/plugin.sock\"\n", os.Getuid())
	fmt.Println("  3. Start daemon: systemctl --user enable --now drive-bucket-daemon.service")
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func resolveOAuthCreds(credsFile, clientID, clientSecret string) (string, string, error) {
	if credsFile != "" {
		c, err := gdrive.LoadClientCredentials(credsFile)
		if err != nil {
			return "", "", err
		}
		return c.ClientID, c.ClientSecret, nil
	}
	if clientID == "" || clientSecret == "" {
		return "", "", errors.New("provide -credentials <client_secret.json> or both -client-id and -client-secret")
	}
	return clientID, clientSecret, nil
}

func runAuth(args []string) error {
	fs := flag.NewFlagSet("auth", flag.ContinueOnError)
	credsFile := fs.String("credentials", "", "Path to Google Cloud Console client_secret.json (Desktop app)")
	clientID := fs.String("client-id", os.Getenv("DBKT_GDRIVE_CLIENT_ID"), "Google Cloud OAuth2 Client ID")
	clientSecret := fs.String("client-secret", os.Getenv("DBKT_GDRIVE_CLIENT_SECRET"), "Google Cloud OAuth2 Client Secret")
	tokenOut := fs.String("token-out", "./gdrive-token.json", "Destination path for OAuth2 token JSON (0600)")
	listenAddr := fs.String("listen", "127.0.0.1:8765", "Local OAuth callback address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cid, csec, err := resolveOAuthCreds(*credsFile, *clientID, *clientSecret)
	if err != nil {
		return err
	}
	return performOAuthFlow(cid, csec, gdrive.FileTokenStore{Path: *tokenOut}, *listenAddr)
}

func performOAuthFlow(clientID, clientSecret string, store gdrive.TokenPersistence, listenAddr string) error {
	var stateBytes [16]byte
	if _, err := rand.Read(stateBytes[:]); err != nil {
		return err
	}
	state := hex.EncodeToString(stateBytes[:])
	verifier, challenge, err := gdrive.GeneratePKCE()
	if err != nil {
		return err
	}
	redirectURI := "http://" + listenAddr + "/callback"

	codeCh := make(chan string, 1)
	errCh := make(chan error, 1)

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") != state {
			http.Error(w, "invalid OAuth state", http.StatusBadRequest)
			errCh <- errors.New("oauth state mismatch")
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "missing authorization code", http.StatusBadRequest)
			errCh <- errors.New("missing authorization code")
			return
		}
		_, _ = w.Write([]byte("drive-bucket authorization complete. You may close this tab.\n"))
		codeCh <- code
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	fmt.Println("Open this URL in your browser to authorize drive-bucket:")
	fmt.Println("")
	fmt.Println(gdrive.AuthURL(clientID, redirectURI, state, challenge))
	fmt.Println("")
	fmt.Printf("Waiting for OAuth callback on %s...\n", redirectURI)

	select {
	case err := <-errCh:
		return err
	case code := <-codeCh:
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		tok, err := gdrive.ExchangeCode(ctx, clientID, clientSecret, redirectURI, code, verifier)
		if err != nil {
			return err
		}
		if err := store.Save(ctx, tok); err != nil {
			return err
		}
		fmt.Println("OAuth2 token saved securely.")
		return nil
	case <-time.After(5 * time.Minute):
		return errors.New("timed out waiting for OAuth callback")
	}
}

func runHealthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	url := fs.String("url", firstNonEmpty(os.Getenv("DBKT_HEALTH_URL"), "http://127.0.0.1:5572/healthz"), "Healthz endpoint URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(*url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck failed with HTTP %d", resp.StatusCode)
	}
	return nil
}

func runKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	outPath := fs.String("out", "", "Optional path to write secrets with 0600 permissions instead of stdout")
	force := fs.Bool("force", false, "Allow -out to overwrite an existing file (DANGEROUS: may destroy your only master key copy)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	masterKey, err := crypto.GenerateMasterKey()
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(masterKey)

	akBytes := make([]byte, 12)
	skBytes := make([]byte, 24)
	if _, err := rand.Read(akBytes); err != nil {
		return err
	}
	if _, err := rand.Read(skBytes); err != nil {
		return err
	}

	content := fmt.Sprintf(
		"# Store these secrets securely (e.g. password manager + 0600 env file).\n"+
			"# WARNING: Losing DBKT_MASTER_KEY_HEX makes encrypted Google Drive data unrecoverable.\n"+
			"DBKT_MASTER_KEY_HEX=%s\n"+
			"DBKT_S3_ACCESS_KEY=DBKT_%s\n"+
			"DBKT_S3_SECRET_KEY=%s\n",
		hex.EncodeToString(masterKey),
		hex.EncodeToString(akBytes),
		hex.EncodeToString(skBytes),
	)
	if strings.TrimSpace(*outPath) != "" {
		if err := writeNewSecretFile(*outPath, []byte(content), *force); err != nil {
			return err
		}
		fmt.Printf("Wrote freshly generated secrets to %s (0600)\n", *outPath)
		return nil
	}
	fmt.Print(content)
	return nil
}

// writeNewSecretFile creates path with 0600 permissions. It refuses to replace an existing file
// unless force is set, because overwriting a secrets file can destroy the only copy of the
// master key and make all encrypted data unrecoverable.
func writeNewSecretFile(path string, data []byte, force bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing %s: it may hold your only copy of DBKT_MASTER_KEY_HEX (use -force to replace it)", path)
		}
		return err
	}
	// Enforce 0600 even when -force reuses a file created with wider permissions.
	if err := f.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func isStdinPiped(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) == 0
}

func resolveHashPasswordInput(flagVal string, stdin io.Reader, stdinPiped bool, envVal string, promptOut io.Writer) (string, error) {
	if flagVal != "" {
		return flagVal, nil
	}
	if stdinPiped && stdin != nil {
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed != "" {
			return trimmed, nil
		}
	}
	if envVal != "" && !strings.HasPrefix(envVal, "pbkdf2$") {
		return envVal, nil
	}
	if stdin != nil && (!stdinPiped || envVal == "") {
		if !stdinPiped && promptOut != nil {
			fmt.Fprint(promptOut, "Enter admin password (min 12 chars), then press Enter: ")
		}
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if !stdinPiped && promptOut != nil {
			fmt.Fprintln(promptOut)
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	if strings.HasPrefix(envVal, "pbkdf2$") {
		return "", errors.New("DBKT_UI_PASS already contains a pbkdf2$ hash; pass plaintext via stdin or -password")
	}
	return "", nil
}

func runHashPassword(args []string) error {
	fs := flag.NewFlagSet("hash-password", flag.ContinueOnError)
	password := fs.String("password", "", "Admin password to hash (min 12 chars). Avoid: it is visible in shell history and ps; prefer stdin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pw, err := resolveHashPasswordInput(*password, os.Stdin, isStdinPiped(os.Stdin), os.Getenv("DBKT_UI_PASS"), os.Stderr)
	if err != nil {
		return err
	}
	if len(pw) < 12 {
		return errors.New("password must be at least 12 characters (provide it on stdin, via DBKT_UI_PASS, or -password)")
	}
	h, err := webui.HashPassword(pw)
	if err != nil {
		return err
	}
	// Hash on stdout (safe for $(...) capture); quoting guidance on stderr. The hash contains '$',
	// which Docker Compose and double-quoted shell strings would otherwise interpolate.
	fmt.Println(h)
	fmt.Fprintln(os.Stderr, "# The hash contains '$'. Quote it so it is not interpolated:")
	fmt.Fprintf(os.Stderr, "#   shell / systemd EnvironmentFile : DBKT_UI_PASS='%s'\n", h)
	fmt.Fprintf(os.Stderr, "#   Docker/Podman Compose (.env/yaml): DBKT_UI_PASS=%s\n", strings.ReplaceAll(h, "$", "$$"))
	fmt.Fprintln(os.Stderr, "#   config.json                       : \"ui\": {\"password\": \"<hash as printed>\"}")
	return nil
}

// isLoopbackListenAddr reports whether a listen address only binds to the loopback interface.
func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func warnInsecureConfigPermissions(logger *slog.Logger, path string) {
	if path == "" || runtime.GOOS == "windows" {
		return
	}
	fi, err := os.Stat(filepath.Clean(path))
	if err != nil {
		return
	}
	if mode := fi.Mode().Perm(); mode&0o077 != 0 {
		logger.Warn("configuration file is readable by group/others; chmod 0600 recommended",
			"path", path, "mode", fmt.Sprintf("%04o", mode))
	}
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}

func listenOptionalTLS(network, addr string, tlsCfg config.TLSConfig) (net.Listener, error) {
	ln, err := net.Listen(network, addr)
	if err != nil {
		return nil, err
	}
	if !tlsCfg.Enabled() {
		return ln, nil
	}
	cert, err := tls.LoadX509KeyPair(tlsCfg.CertPath, tlsCfg.KeyPath)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("load tls cert/key: %w", err)
	}
	tcfg := hardenedTLSConfig()
	tcfg.Certificates = []tls.Certificate{cert}
	tcfg.NextProtos = []string{"h2", "http/1.1"}
	return tls.NewListener(ln, tcfg), nil
}

func hardenedTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
}

// mergeVaultOAuthCreds updates gdrive_client_id and gdrive_client_secret inside Vault KV v2
// while aborting on any non-404 ReadKV error so existing master/S3 keys are never wiped.
func mergeVaultOAuthCreds(ctx context.Context, vc *vault.Client, secretPath, clientID, clientSecret string) error {
	cur, err := vc.ReadKV(ctx, secretPath)
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return fmt.Errorf("read existing vault secrets %q before update: %w", secretPath, err)
	}
	if cur == nil {
		cur = make(map[string]string)
	}
	cur["gdrive_client_id"] = clientID
	cur["gdrive_client_secret"] = clientSecret
	return vc.WriteKV(ctx, secretPath, cur)
}

// writeInitVaultSecrets writes initial secrets to Vault KV v2 only if the target path does not
// already hold secrets (unless force is true), preventing accidental master-key destruction.
func writeInitVaultSecrets(ctx context.Context, vc *vault.Client, secretPath string, secrets map[string]string, force bool) error {
	existing, err := vc.ReadKV(ctx, secretPath)
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return fmt.Errorf("check existing vault secret %q: %w", secretPath, err)
	}
	if err == nil && len(existing) > 0 && !force {
		return fmt.Errorf("vault secret %q already exists; refusing to overwrite master key without -force", secretPath)
	}
	return vc.WriteKV(ctx, secretPath, secrets)
}
