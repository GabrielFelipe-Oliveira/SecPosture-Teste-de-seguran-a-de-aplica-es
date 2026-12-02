# Publicar o SecPosture QA gratuitamente no Render

## Configuração do serviço

- Tipo: **Web Service**
- Runtime: **Node**
- Build Command: `npm ci`
- Start Command: `npm start`
- Instance Type: **Free**
- Variáveis de ambiente: não é necessário cadastrar nenhuma para a configuração padrão. **Não** defina `ALLOW_PRIVATE_TARGETS=true`.

O servidor já lê a porta de `process.env.PORT`, como o Render exige.

## Atenção antes de publicar

- Esta cópia começa com o histórico vazio. O ZIP original não foi alterado.
- O histórico continua sendo salvo em arquivo local; no Render Free, arquivos locais são temporários. O histórico pode ser perdido quando o serviço dormir, reiniciar ou receber um novo deploy.
- O sistema não possui autenticação: as análises e o histórico são compartilhados entre visitantes, e as rotas atuais permitem excluir registros. Não use URLs com tokens, dados privados ou alvos internos.
- O plano gratuito pode colocar o serviço em repouso após 15 minutos sem tráfego; a primeira visita seguinte pode demorar cerca de um minuto para acordar.

## Arquivos

Envie para o GitHub o conteúdo desta pasta (incluindo `package.json`, `package-lock.json`, `server.js`, `public/` e `data/`). Não envie `node_modules/`.
