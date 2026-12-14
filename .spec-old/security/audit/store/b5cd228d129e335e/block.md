CHECK G10: FINDING — res.cookie('token', token) sem opções grava o cookie de sessão (JWT) sem HttpOnly, Secure nem SameSite, deixando o token legível por JavaScript (roubo via XSS) e sem defesa CSRF
  owasp: A02, A04
  where: lib/insecurity.ts:46
  severity-hint: medium
  poc: poc/G10.sh
  expect: resposta a uma requisição com Bearer válido traz Set-Cookie: token=... sem os atributos HttpOnly/Secure/SameSite — o PoC lista o cabeçalho e aponta os ausentes
