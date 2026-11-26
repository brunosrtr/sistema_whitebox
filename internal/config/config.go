// Package config carrega e valida a configuração. Falha fechado: se algo
// obrigatório estiver ausente ou fraco, o app se recusa a subir.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
)

type Config struct {
	Addr        string
	DatabaseURL string
	// Origin é a origem pública exata (ex.: https://localhost:8443). Usada
	// para validar Host e Origin em toda requisição.
	Origin     string
	OriginHost string
	Pepper     []byte
	// TrustProxy faz o app usar X-Real-IP (definido pelo Caddy) como IP do
	// cliente. Só deve ser true quando o app não está exposto diretamente.
	TrustProxy bool
}

const minPepperLen = 32

// readSecret lê NAME_FILE (preferido) ou NAME.
func readSecret(name string) (string, error) {
	if p := os.Getenv(name + "_FILE"); p != "" {
		// #nosec G304 G703 -- o caminho vem de variável de ambiente definida
		// por quem opera o container, nunca de uma requisição HTTP.
		b, err := os.ReadFile(p)
		if err != nil {
			return "", fmt.Errorf("lendo %s_FILE: %w", name, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(os.Getenv(name)), nil
}

// DatabaseURL lê só a URL do banco. Usado pelo comando migrate, que roda
// num container separado sem pepper nem configuração web.
func DatabaseURL() (string, error) {
	u, err := readSecret("DATABASE_URL")
	if err != nil {
		return "", err
	}
	if u == "" {
		return "", errors.New("DATABASE_URL (ou DATABASE_URL_FILE) é obrigatório")
	}
	return u, nil
}

func Load() (*Config, error) {
	c := &Config{Addr: os.Getenv("APP_ADDR")}
	if c.Addr == "" {
		c.Addr = ":8080"
	}

	var err error
	if c.DatabaseURL, err = DatabaseURL(); err != nil {
		return nil, err
	}

	pepper, err := readSecret("APP_PEPPER")
	if err != nil {
		return nil, err
	}
	if len(pepper) < minPepperLen {
		return nil, fmt.Errorf("APP_PEPPER deve ter pelo menos %d caracteres", minPepperLen)
	}
	c.Pepper = []byte(pepper)

	origin := os.Getenv("APP_ORIGIN")
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return nil, errors.New("APP_ORIGIN deve ser uma origem https sem caminho, ex.: https://localhost:8443")
	}
	c.Origin = u.Scheme + "://" + u.Host
	c.OriginHost = u.Host

	switch os.Getenv("APP_TRUST_PROXY") {
	case "", "false":
	case "true":
		c.TrustProxy = true
	default:
		return nil, errors.New("APP_TRUST_PROXY deve ser true ou false")
	}
	return c, nil
}
