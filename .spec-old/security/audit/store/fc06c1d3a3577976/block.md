CHECK E003: CLEAN — `GET /api/Products` lista o catalogo semeado (sem dado de usuario, sem escopo de dono); ACCESS marca allow para todos os papeis
  owasp: A01
  where: routes/products.ts:10-12, server.ts:31
