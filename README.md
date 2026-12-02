# SecPosture QA

Navegue - https://secposture-qa.onrender.com/

Análise real de latência, HTTPS/TLS e Security Headers, com interface moderna em tema claro (Tailwind + Chart.js + FontAwesome).

## Executar
    npm install
    npm start            # http://localhost:3000

Para testar sites locais (localhost/rede interna), apenas em desenvolvimento:

    ALLOW_PRIVATE_TARGETS=true npm start

## API
- `POST /api/scan` `{ "url": "...", "options": { "timeout": 10000, "samples": 3, "userAgent": "..." } }` — stream NDJSON (plan/step/result/error)
- `POST /api/scan?stream=false` — resposta única em JSON
- `GET /api/history`, `GET /api/history/:id`, `DELETE /api/history[/:id]`

## Segurança
Alvos que resolvem para IPs internos/privados são bloqueados (SSRF), inclusive no momento da conexão (anti DNS rebinding). Use apenas em sites que você administra ou tem autorização para analisar.
