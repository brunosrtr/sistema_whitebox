# Base oficial fixada por digest. Ela ainda não traz as últimas correções de
# segurança do Alpine (ex.: OpenSSL), então aplicamos só os patches do mesmo
# ramo do Alpine, sem trocar a versão do PostgreSQL.
FROM postgres:17-alpine@sha256:526f86d93c6ea08fd3f1fe5605650cacc781b2c6013169a0ad8f42c7d3d84f32
RUN apk upgrade --no-cache
