// Comandos:
//
//	app serve                     sobe o servidor (padrão)
//	app migrate                   aplica o schema (rodar com o dono do banco)
//	app bootstrap-admin <email>   cria o primeiro admin com senha aleatória
//	app healthcheck               usado pelo HEALTHCHECK do container
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"sistema-seguro/internal/auth"
	"sistema-seguro/internal/config"
	"sistema-seguro/internal/store"
	"sistema-seguro/internal/web"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(log)
	case "migrate":
		err = migrate(log)
	case "bootstrap-admin":
		if len(os.Args) != 3 {
			err = errors.New("uso: app bootstrap-admin <email>")
		} else {
			err = bootstrapAdmin(os.Args[2])
		}
	case "healthcheck":
		err = healthcheck()
	default:
		err = fmt.Errorf("comando desconhecido: %q", cmd)
	}
	if err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func setup(ctx context.Context) (*config.Config, *store.Store, *auth.Hasher, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, nil, err
	}
	// O app não migra: roda com um usuário de banco sem permissão de DDL.
	// O schema é aplicado antes, pelo comando migrate.
	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("banco: %w", err)
	}
	h, err := auth.NewHasher(cfg.Pepper)
	if err != nil {
		st.Close()
		return nil, nil, nil, err
	}
	return cfg, st, h, nil
}

func migrate(log *slog.Logger) error {
	ctx := context.Background()
	url, err := config.DatabaseURL()
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, url)
	if err != nil {
		return fmt.Errorf("banco: %w", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("migração: %w", err)
	}
	log.Info("migração aplicada")
	return nil
}

func serve(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, st, h, err := setup(ctx)
	if err != nil {
		return err
	}
	defer st.Close()

	srv, err := web.New(cfg, st, h, log)
	if err != nil {
		return err
	}

	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := st.PurgeExpiredSessions(ctx); err != nil {
					log.Error("purge sessions", "err", err)
				}
			}
		}
	}()

	hs := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	log.Info("listening", "addr", cfg.Addr, "origin", cfg.Origin)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return hs.Shutdown(shutdownCtx)
}

func bootstrapAdmin(rawEmail string) error {
	ctx := context.Background()
	email, err := auth.NormalizeEmail(rawEmail)
	if err != nil {
		return err
	}
	_, st, h, err := setup(ctx)
	if err != nil {
		return err
	}
	defer st.Close()

	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	pw := base64.RawURLEncoding.EncodeToString(b)
	hash, err := h.Hash(ctx, pw)
	if err != nil {
		return err
	}
	if err := st.BootstrapAdmin(ctx, email, "Administrador", hash); err != nil {
		return err
	}
	// Impresso uma única vez, só no terminal de quem rodou o comando.
	fmt.Fprintf(os.Stderr, "\nAdmin criado: %s\nSenha (anote agora, não será exibida de novo): %s\n\n", email, pw)
	return nil
}

func healthcheck() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1"+cfg.Addr+"/healthz", nil)
	if err != nil {
		return err
	}
	req.Host = cfg.OriginHost
	c := &http.Client{Timeout: 3 * time.Second}
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", res.StatusCode)
	}
	return nil
}
