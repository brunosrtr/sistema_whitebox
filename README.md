# Sistema Seguro

Cadastro, login e listagem de usuários. Só ADMIN faz manutenção (editar, mudar role, desativar, excluir).

## Como rodar

Requisitos: Docker (com Compose v2) e `openssl`. No Windows, rode os comandos no Git Bash ou no WSL.

```bash
./scripts/init-secrets.sh
docker compose up -d --build
docker compose run --rm app bootstrap-admin admin@exemplo.com
```

O `up` roda primeiro o serviço `migrate` (aplica o schema com o dono do banco e termina) e só depois sobe o app. O último comando imprime **uma única vez** a senha aleatória do admin. Acesse https://localhost:8443. O certificado é emitido por uma CA local do Caddy, então o navegador vai alertar; aceite o aviso.

Por padrão a porta 8443 só escuta no loopback. Para acessar de outra máquina: `BIND_ADDR=0.0.0.0 docker compose up -d`.

Para zerar tudo: `docker compose down -v && rm -rf .secrets`.

### Confiar no certificado local (opcional)

O Caddy emite o certificado com uma CA própria. Para o navegador parar de alertar, exporte a raiz e marque como confiável (no macOS, abra o arquivo no Acesso às Chaves e escolha "Confiar sempre"):

```bash
docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt
```

### Primeiro acesso do admin

Depois do login, o admin é levado à tela **Segurança** para cadastrar o MFA: escaneie o QR code com um app autenticador (Google Authenticator, Microsoft Authenticator, Authy, 1Password) e guarde os 10 códigos de recuperação. Sem MFA, a conta ADMIN não acessa nada administrativo.

## Testes

```bash
docker run -d --rm --name ss-testdb -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:17-alpine
TEST_DATABASE_URL="postgres://postgres:test@127.0.0.1:55432/postgres?sslmode=disable" go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

Os testes de integração (`internal/web/integration_test.go`) percorrem a matriz de autorização (anônimo, USER e ADMIN contra cada rota) e rodam com o papel restrito `app_rw`, como em produção: um GRANT faltando quebra o teste.

Os testes de concorrência (`internal/web/race_test.go`) disparam dezenas de tentativas simultâneas e conferem, no audit log, que nenhum limite foi ultrapassado.

Vulnerabilidades em dependências: `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` na raiz e em `proxy/`. Para as imagens, `docker scout cves <imagem>` (exige login no Docker Hub).

Análise estática: `go vet ./...`, `go run honnef.co/go/tools/cmd/staticcheck@latest ./...` e `go run github.com/securego/gosec/v2/cmd/gosec@latest ./...` (cada `#nosec` tem a justificativa escrita ao lado).

## Controles de segurança

| Ameaça | Controle | Onde |
|---|---|---|
| Vazamento do banco | Argon2id (64 MiB, t=3, p=2) + pepper HMAC fora do banco; parâmetros adulterados são rejeitados | `internal/auth/password.go` |
| DoS pelo hash | No máximo 4 hashes simultâneos, espera de até 3 s (depois 503); senha limitada a 128 bytes. Sobrecarga nunca conta como senha errada | `password.go`, `handlers.go` |
| Brute force | Volume por IP (IPv6 agrupado por /64, para não trocar de endereço a cada tentativa); 5 tentativas por **IP+conta** em 15 min bloqueiam só aquele IP para aquela conta; 20 falhas na conta (ataque distribuído) bloqueiam a conta por 15 min | `handlers.go`, `server.go`, `store.go` |
| DoS de conta | Errar a senha de outra pessoa bloqueia o atacante, não a vítima: só falhas contam e a chave inclui o IP | `handlers.go` |
| DoS no rate limiter | Com o mapa cheio, chaves expiradas são liberadas na hora em vez de negar todos; cada chave guarda no máximo N registros | `ratelimit.go` |
| Enumeração de usuários | Mesma mensagem e mesmo custo de tempo (hash fictício) no login; cadastro responde igual para e-mail novo ou existente | `web/handlers.go` |
| Senhas fracas | Mínimo de 12 caracteres (NIST 800-63B). Recusa senha com o e-mail ou o nome, sequências (`abcdefghijkl`, `qwertyuiopas`) e senhas cujo **resíduo** (o que sobra sem trechos comuns e sequências) tem menos de 8 caracteres: `password12345678` é recusada | `auth/validate.go` |
| Sequestro de sessão | Token de 256 bits; só o SHA-256 vai para o banco; cookie `__Host-` com `Secure`, `HttpOnly`, `SameSite=Strict`; expira por inatividade (15 min) e por tempo absoluto (8 h) | `store.go` |
| Session fixation | Sessão nova a cada login; a anterior é apagada | `handlers.go` |
| CSRF (inclusive no login) | `Origin` obrigatório e igual à origem configurada, `Sec-Fetch-Site`, token por sessão comparado em tempo constante | `server.go` |
| Escalada de privilégio | Três camadas: `adminGate` (qualquer `/admin*` normalizado), `requireAdmin` por rota, e o store relendo a role do ator no banco dentro da transação | `server.go`, `store/admin.go` |
| Mass assignment | Cadastro grava role `USER` fixa no SQL; a role só pode mudar pelo fluxo admin, validada contra uma allowlist | `store.go`, `handlers.go` |
| IDOR | UUID v4 validado por regex; a autorização não depende do ID | `handlers.go` |
| Senha vazada ou adivinhada | **MFA com TOTP** (RFC 6238): obrigatório para ADMIN, opcional para USER. Login em duas etapas; o desafio entre senha e código não é uma sessão (cookie próprio, 5 min, 5 tentativas). 5 códigos errados por usuário em 15 min bloqueiam, e cada erro conta no bloqueio da conta | `auth/mfa.go`, `web/mfa.go`, `store/mfa.go` |
| Tentativas em paralelo | Todo limite de tentativas **reserva a vaga antes de conferir** (um `UPDATE ... WHERE tentativas < N` atômico no banco, ou o lock do limitador em memória). Disparar 40 requisições ao mesmo tempo não passa de 5 conferências — no login, no código MFA e no step-up (`race_test.go`) | `handlers.go`, `web/mfa.go`, `store/mfa.go` |
| Brute force do código MFA ao longo do tempo | Teto persistente de 100 erros seguidos (NIST 800-63B); atingido, nem o código certo entra até um admin resetar o MFA. Só quem já sabe a senha chega a errar o código, então isso não permite travar contas alheias | `store/mfa.go` |
| Replay de código MFA | O último passo de tempo aceito fica gravado; o `UPDATE` só passa se o passo for maior (atômico). Um código interceptado não vale de novo, nem em requisições simultâneas | `auth/mfa.go`, `store/mfa.go` |
| Vazamento do segredo MFA | Segredo cifrado com AES-256-GCM (chave derivada do pepper via HKDF, rótulo próprio), com o ID do usuário como dado associado: dump do banco não basta, e copiar o segredo de um usuário para outro não funciona. Códigos de recuperação (50 bits) guardados só como HMAC, de uso único | `auth/mfa.go` |
| Admin sem MFA | Privilégio efetivo de admin = role ADMIN + MFA ativo, conferido no handler **e** no banco. Admin promovido ou bootstrap sem MFA é tratado como USER até cadastrar. ADMIN não pode desativar o próprio MFA (regra também no SQL); outro admin pode resetar | `store/store.go`, `store/admin.go`, `store/mfa.go` |
| Abuso de admin / sessão roubada | Re-autenticação com **senha + código MFA novo** em toda alteração; 5 falhas no step-up **encerram a sessão**; admin não pode rebaixar, desativar nem excluir a si mesmo; não é possível remover o último admin; mudança de role, status ou e-mail derruba as sessões do alvo | `handlers.go`, `admin.go` |
| Sessões acumuladas | No máximo 5 sessões por usuário; as mais antigas caem | `store.go` |
| SQL injection | Somente queries parametrizadas (pgx) | `store/` |
| XSS | `html/template` com escape contextual; CSP sem scripts; nomes com caracteres de controle ou bidi são rejeitados | `templates/`, `validate.go` |
| Vazamento para a apresentação | Templates recebem só view models: o hash da senha nunca chega à camada de HTML | `handlers.go` |
| Homógrafos | E-mails só em ASCII, normalizados para minúsculas, com `UNIQUE` no banco | `validate.go`, `schema.sql` |
| Clickjacking e vazamentos | `frame-ancestors 'none'`, HSTS, `nosniff`, `no-referrer`, COOP/CORP, `no-store` | `server.go` |
| Host header / DNS rebinding | `Host` precisa ser igual a `APP_ORIGIN` (senão 421) | `server.go` |
| Falsificação de IP | Só confia em `X-Real-IP` com `APP_TRUST_PROXY=true`; o Caddy sobrescreve o header | `proxy/Caddyfile` |
| Slowloris e corpo gigante | Timeouts de leitura e escrita, headers até 16 KB, corpo até 16 KB | `cmd/app/main.go` |
| Auditoria | `audit_log` com trigger que impede UPDATE e DELETE, e o papel do app só tem INSERT/SELECT nele | `schema.sql` |
| Comprometimento do app | O app roda como `app_rw`, sem superusuário nem DDL: não altera schema, não desliga o trigger da auditoria, não apaga o log e não troca hash de senha. O schema é aplicado por um serviço `migrate` separado; a credencial do dono nunca chega ao container do app | `schema.sql`, `scripts/db-init.sh`, `docker-compose.yml` |
| Configuração fraca | Sobe só com segredo forte e origem https; nenhum segredo ou senha padrão no código; admin criado com senha aleatória | `config.go`, `main.go` |
| Container | Distroless e não-root (app **e** proxy, sem nenhuma capability), filesystem read-only, `no-new-privileges`, limites de memória e processos. O app só fica em redes internas, **sem rota para a internet** (sem exfiltração nem shell reverso se for comprometido); só o proxy tem rede pública. Porta só no loopback por padrão | `Dockerfile`, `proxy/Dockerfile`, `docker-compose.yml` |
| Supply chain | Imagens base fixadas por digest. O **Caddy é compilado aqui** (v2.11.9) com dependências atualizadas e o mesmo Go 1.26.11 do app: a imagem oficial trazia vulnerabilidades conhecidas em `net/http`, `x/net` e `x/crypto`. Postgres recebe os patches de segurança do Alpine. `govulncheck` sem achados no app e no proxy | `proxy/`, `db/Dockerfile`, `go.mod` |

## Fora do escopo desta versão (próximos passos)

- Verificação de e-mail no cadastro. Hoje qualquer pessoa pode cadastrar qualquer e-mail.
- Lista de senhas vazadas maior (offline, HIBP).
- Um ataque distribuído com muitos IPs ainda consegue bloquear uma conta por 15 min (20 falhas). Com MFA ativo, a senha sozinha já não dá acesso, então esse limite poderia ser relaxado para contas com MFA.
- Trocar o pepper invalida as senhas e os segredos de MFA (as chaves derivam dele). Uma rotação exigiria re-cifrar os segredos.
- WebAuthn/passkeys seriam mais resistentes a phishing que TOTP.
- O rate limit fica em memória: vale para uma instância só. Com várias réplicas, mover para Redis.
- A conexão app↔banco não usa TLS (`sslmode=disable`). O banco fica numa rede Docker interna, sem rota para fora.
