// Build próprio do Caddy (v2.11.9) com dependências atualizadas.
//
// A imagem oficial mais recente ainda traz versões de golang.org/x/net,
// x/crypto e klauspost/compress com vulnerabilidades conhecidas, e foi
// compilada com um Go que tem falhas em net/http. Compilando aqui, o proxy
// (o único componente exposto à rede) usa o mesmo Go 1.26 corrigido do app
// e roda em imagem distroless, sem root.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func main() {
	caddycmd.Main()
}
