package ratelimit

import (
	"strconv"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(3, time.Minute)
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if !l.Allow("k") {
			t.Fatalf("tentativa %d negada", i)
		}
	}
	if l.Allow("k") {
		t.Fatal("4ª tentativa aceita")
	}
	if !l.Allow("outra") {
		t.Fatal("chaves devem ser independentes")
	}
	now = now.Add(61 * time.Second)
	if !l.Allow("k") {
		t.Fatal("janela não expirou")
	}
}

func TestFailureLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(3, time.Minute)
	l.now = func() time.Time { return now }
	if l.Blocked("k") {
		t.Fatal("bloqueado sem falhas")
	}
	l.Hit("k")
	l.Hit("k")
	if l.Blocked("k") {
		t.Fatal("bloqueado antes do limite")
	}
	if !l.Hit("k") {
		t.Fatal("3ª falha deveria bloquear")
	}
	if !l.Blocked("k") {
		t.Fatal("não bloqueou")
	}
	for i := 0; i < 1000; i++ { // falhas extras não fazem a chave crescer sem limite
		l.Hit("k")
	}
	if n := len(l.hits["k"]); n > 3 {
		t.Fatalf("chave cresceu para %d registros", n)
	}
	l.Reset("k")
	if l.Blocked("k") {
		t.Fatal("Reset não limpou")
	}
}

// Com o mapa cheio de chaves expiradas, uma chave nova deve ser aceita
// (antes: todos eram negados até o GC rodar).
func TestFullMapSweep(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(5, time.Minute)
	l.now = func() time.Time { return now }
	for i := 0; i < maxKeys; i++ {
		l.Allow(strconv.Itoa(i))
	}
	if len(l.hits) < maxKeys {
		t.Skip("chaves colidiram")
	}
	now = now.Add(2 * time.Minute)
	if !l.Allow("nova") {
		t.Fatal("chave nova negada com mapa cheio de chaves expiradas")
	}
}
