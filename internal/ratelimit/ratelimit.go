// Package ratelimit implementa uma janela deslizante em memória.
// Suficiente para uma instância única; para várias, trocar por Redis.
package ratelimit

import (
	"sync"
	"time"
)

const (
	maxKeys = 100_000
	// Intervalo mínimo entre varreduras forçadas quando o mapa enche, para
	// que um flood não transforme cada requisição numa varredura O(n).
	sweepEvery = time.Second
)

type Limiter struct {
	mu        sync.Mutex
	hits      map[string][]time.Time
	max       int
	window    time.Duration
	now       func() time.Time
	lastSweep time.Time
}

func New(max int, window time.Duration) *Limiter {
	l := &Limiter{hits: map[string][]time.Time{}, max: max, window: window, now: time.Now}
	go l.gc()
	return l
}

// Allow registra uma tentativa e diz se ela está dentro do limite.
// Use para limitar volume (todas as tentativas contam).
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.countLocked(key) >= l.max {
		return false
	}
	return l.recordLocked(key)
}

// Blocked diz se a chave já atingiu o limite, sem registrar nada.
// Use com Hit para limitar apenas falhas (ex.: senha errada).
func (l *Limiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.countLocked(key) >= l.max
}

// Hit registra uma falha e diz se, com ela, a chave atingiu o limite.
// Se a memória estiver cheia e a falha não puder ser registrada, trata a
// chave como bloqueada: falhas nunca deixam de contar.
func (l *Limiter) Hit(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.recordLocked(key) {
		return true
	}
	return l.countLocked(key) >= l.max
}

// Reset apaga o histórico da chave (ex.: após login bem-sucedido).
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hits, key)
}

// countLocked descarta registros fora da janela e devolve quantos restam.
func (l *Limiter) countLocked(key string) int {
	h, ok := l.hits[key]
	if !ok {
		return 0
	}
	cut := l.now().Add(-l.window)
	i := 0
	for i < len(h) && !h[i].After(cut) {
		i++
	}
	h = h[i:]
	if len(h) == 0 {
		delete(l.hits, key)
		return 0
	}
	l.hits[key] = h
	return len(h)
}

// recordLocked registra um evento. Cada chave guarda no máximo `max`
// registros, então a memória por chave é limitada.
func (l *Limiter) recordLocked(key string) bool {
	h, exists := l.hits[key]
	if !exists && len(l.hits) >= maxKeys {
		// Mapa cheio: tenta liberar chaves expiradas antes de recusar.
		// Sem isso, um flood de chaves distintas negaria o serviço a todos
		// até o próximo ciclo do GC.
		if l.now().Sub(l.lastSweep) >= sweepEvery {
			l.sweepLocked()
		}
		if len(l.hits) >= maxKeys {
			return false
		}
	}
	if len(h) >= l.max {
		return true // já está no teto; não precisa crescer
	}
	l.hits[key] = append(h, l.now())
	return true
}

func (l *Limiter) sweepLocked() {
	l.lastSweep = l.now()
	cut := l.now().Add(-l.window)
	for k, h := range l.hits {
		if len(h) == 0 || !h[len(h)-1].After(cut) {
			delete(l.hits, k)
		}
	}
}

func (l *Limiter) gc() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for range t.C {
		l.mu.Lock()
		l.sweepLocked()
		l.mu.Unlock()
	}
}
