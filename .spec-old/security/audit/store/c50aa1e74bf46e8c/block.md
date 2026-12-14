CHECK G16: FINDING — Dockerfile usa imagem base por tag mutável `node:24-slim` (sem digest) → build não reprodutível/drift de cadeia; sem pipeline de CI que rode auditoria de dependências (A03)
  owasp: A03
  where: Dockerfile:1, Dockerfile:8, Dockerfile:4
  severity-hint: medium
