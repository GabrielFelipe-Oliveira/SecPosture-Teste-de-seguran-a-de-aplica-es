(() => {
  'use strict';

  /* ------------------------------------------------------------------ */
  /* Utilidades                                                          */
  /* ------------------------------------------------------------------ */
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmtDate = (iso) => new Date(iso).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' });
  const toneOf = (status) => ({ pass: 'ok', warn: 'warn', fail: 'bad' }[status] || 'blue');
  const TONE_HEX = { ok: '#234f73', warn: '#b7791f', bad: '#c04452', blue: '#234f73' };
  const DASHBOARD_BLUE = '#234f73';
  const AVAILABLE_TESTS = ['latency', 'https_tls', 'hsts', 'csp', 'clickjacking', 'mime'];

  const STATUS = {
    pass: { icon: 'fa-check', label: 'Aprovado' },
    warn: { icon: 'fa-triangle-exclamation', label: 'Atenção' },
    fail: { icon: 'fa-xmark', label: 'Falha' },
  };

  /* ------------------------------------------------------------------ */
  /* Estado e configurações                                              */
  /* ------------------------------------------------------------------ */
  const DEFAULTS = {
    timeout: 10000,
    samples: 3,
    userAgent: 'Mozilla/5.0 (compatible; SecurityPostureScanner/1.0)',
    expandAll: false,
  };
  function loadSettings() {
    try { return { ...DEFAULTS, ...JSON.parse(localStorage.getItem('secposture.settings') || '{}') }; } catch { return { ...DEFAULTS }; }
  }
  function saveSettings() {
    try { localStorage.setItem('secposture.settings', JSON.stringify(state.settings)); } catch { /* ignore */ }
  }

  const state = {
    view: 'new',
    scanning: false,
    result: null,
    renderedId: null,
    filter: 'all',
    settings: loadSettings(),
    history: [],
    charts: { gauge: null, lat: null },
    metricModalTrigger: null,
  };

  function getSelectedTests() {
    return $$('.test-checkbox:checked').map((input) => input.value).filter((id) => AVAILABLE_TESTS.includes(id));
  }

  function setSelectedTests(tests) {
    const selected = new Set(Array.isArray(tests) ? tests : AVAILABLE_TESTS);
    $$('.test-checkbox').forEach((input) => { input.checked = selected.has(input.value); });
    updateTestCounter();
  }

  function updateTestCounter() {
    const count = getSelectedTests().length;
    const summary = $('#tests-summary-value');
    const capabilities = $('#capabilities-count');
    if (summary) summary.textContent = String(count);
    if (capabilities) capabilities.textContent = `${count} selecionado${count === 1 ? '' : 's'}`;
  }

  /* ------------------------------------------------------------------ */
  /* UI helpers                                                          */
  /* ------------------------------------------------------------------ */
  function toast(msg, type = 'ok') {
    const icon = { ok: 'fa-circle-check', bad: 'fa-circle-exclamation', info: 'fa-circle-info' }[type];
    const el = document.createElement('div');
    el.className = `toast toast-${type}`;
    el.innerHTML = `<i class="fa-solid ${icon}"></i><span>${esc(msg)}</span>`;
    $('#toasts').appendChild(el);
    setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 300); }, 3200);
  }

  function countUp(el, to, duration = 1300, suffix = '') {
    const start = performance.now();
    const tick = (now) => {
      const p = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - p, 4);
      el.textContent = Math.round(to * eased) + suffix;
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }

  async function copyText(text) {
    try { await navigator.clipboard.writeText(text); }
    catch {
      const ta = document.createElement('textarea');
      ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); } finally { ta.remove(); }
    }
    toast('Copiado para a área de transferência', 'ok');
  }

  /* ------------------------------------------------------------------ */
  /* Navegação                                                           */
  /* ------------------------------------------------------------------ */
  function go(view) {
    state.view = view;
    $$('[data-view]').forEach((s) => {
      const on = s.dataset.view === view;
      s.classList.toggle('hidden', !on);
      if (on) { s.classList.remove('view-enter'); void s.offsetWidth; s.classList.add('view-enter'); }
    });
    $$('[data-nav]').forEach((b) => b.classList.toggle('active', b.dataset.nav === view && (b.classList.contains('nav-item') || b.classList.contains('bn-item'))));
    if (view === 'history') loadHistory();
    if (view === 'results') ensureResult();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  async function ensureResult() {
    if (state.result) {
      if (state.renderedId !== state.result.id) renderResults();
      return;
    }
    $('#results-root').classList.add('hidden');
    $('#results-empty').classList.add('hidden');
    try {
      const list = await (await fetch('/api/history')).json();
      state.history = list;
      if (list.length) {
        const full = await (await fetch(`/api/history/${encodeURIComponent(list[0].id)}`)).json();
        state.result = full;
        renderResults();
        return;
      }
    } catch { /* sem backend de histórico */ }
    $('#results-empty').classList.remove('hidden');
  }

  /* ------------------------------------------------------------------ */
  /* Scan (streaming NDJSON)                                             */
  /* ------------------------------------------------------------------ */
  function showError(msg) {
    const el = $('#form-error');
    el.classList.remove('hidden');
    el.style.animation = 'none'; void el.offsetWidth; el.style.animation = '';
    el.innerHTML = `<i class="fa-solid fa-circle-exclamation mr-2"></i>${esc(msg)}`;
  }
  const hideError = () => $('#form-error').classList.add('hidden');

  function showForm() {
    $('#panel-loading').classList.add('hidden');
    $('#panel-form').classList.remove('hidden');
  }
  function showLoading(url) {
    $('#panel-form').classList.add('hidden');
    $('#panel-loading').classList.remove('hidden');
    $('#load-target').textContent = url;
    $('#steps').innerHTML = '';
    $('#scan-log').innerHTML = '';
    setProgress(0);
  }
  function setProgress(pct) {
    $('#load-bar').style.width = pct + '%';
    $('#load-pct').textContent = Math.round(pct) + '%';
  }
  function log(msg, cls = '') {
    const box = $('#scan-log');
    const t = new Date().toLocaleTimeString('pt-BR');
    const ln = document.createElement('div');
    ln.className = 'ln';
    ln.innerHTML = `<span class="ts">${t}</span><span class="${cls}">${esc(msg)}</span>`;
    box.appendChild(ln);
    box.scrollTop = box.scrollHeight;
  }

  const STEP_ICON = {
    pending: '<span class="dot"></span>',
    running: '<span class="spinner"></span>',
    pass: '<i class="fa-solid fa-check"></i>',
    warn: '<i class="fa-solid fa-triangle-exclamation"></i>',
    fail: '<i class="fa-solid fa-xmark"></i>',
  };

  const stepTotals = { total: 0, done: 0 };

  function renderPlan(ev) {
    stepTotals.total = ev.steps.length;
    stepTotals.done = 0;
    $('#steps').innerHTML = ev.steps.map((s) => `
      <li class="step" id="step-${esc(s.id)}" data-status="pending">
        <span class="step-ico">${STEP_ICON.pending}</span>
        <div class="min-w-0"><div class="step-label">${esc(s.label)}</div><div class="step-detail hidden"></div></div>
      </li>`).join('');
    log(`Iniciando análise de ${ev.target}`, 'info');
  }

  function updateStep(ev) {
    const li = $(`#step-${CSS.escape(ev.id)}`);
    if (!li) return;
    const ico = $('.step-ico', li);
    const det = $('.step-detail', li);
    li.classList.add('on');
    li.dataset.status = ev.status;
    li.classList.toggle('running', ev.status === 'running');
    ico.innerHTML = STEP_ICON[ev.status] || STEP_ICON.pending;
    if (ev.status !== 'running') {
      ico.classList.remove('pop'); void ico.offsetWidth; ico.classList.add('pop');
      stepTotals.done++;
      setProgress((stepTotals.done / stepTotals.total) * 100);
    }
    if (ev.detail) { det.textContent = ev.detail; det.classList.remove('hidden'); }
    li.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    const label = $('.step-label', li).textContent;
    if (ev.status === 'running') log(`${label}…`, 'info');
    else log(`${label}: ${ev.detail || ev.status}`, { pass: 'ok', warn: 'warn', fail: 'bad' }[ev.status]);
  }

  async function startScan(rawUrl, requestedTests = null) {
    if (state.scanning) return;
    const url = rawUrl.trim();
    if (!url) { showError('Informe a URL do site que deseja analisar.'); return; }
    const selectedTests = (Array.isArray(requestedTests) ? requestedTests : getSelectedTests())
      .filter((id, index, all) => AVAILABLE_TESTS.includes(id) && all.indexOf(id) === index);
    if (!selectedTests.length) {
      showError('Selecione pelo menos uma verificação antes de iniciar a análise.');
      return;
    }
    state.scanning = true;
    hideError();
    showLoading(url);

    const s = state.settings;
    let result = null;
    let errorMsg = null;

    try {
      const resp = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, options: { timeout: s.timeout, samples: s.samples, userAgent: s.userAgent, tests: selectedTests } }),
      });
      if (!resp.ok) {
        let msg = `Erro ${resp.status} ao iniciar a análise.`;
        try { msg = (await resp.json()).error || msg; } catch { /* ignore */ }
        throw new Error(msg);
      }

      const reader = resp.body.getReader();
      const dec = new TextDecoder();
      let buf = '';

      const handle = async (ev) => {
        if (ev.type === 'plan') { renderPlan(ev); await sleep(250); }
        else if (ev.type === 'step') { updateStep(ev); await sleep(ev.status === 'running' ? 120 : 260); }
        else if (ev.type === 'result') result = ev.data;
        else if (ev.type === 'error') errorMsg = ev.message;
      };

      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, i).trim();
          buf = buf.slice(i + 1);
          if (line) await handle(JSON.parse(line));
        }
      }
      if (buf.trim()) await handle(JSON.parse(buf.trim()));
    } catch (e) {
      errorMsg = errorMsg || e.message || 'Falha inesperada na análise.';
    }

    if (result) {
      log('Análise concluída. Abrindo dashboard…', 'ok');
      setProgress(100);
      await sleep(700);
      state.result = result;
      state.renderedId = null;
      state.scanning = false;
      showForm();
      go('results');
      refreshRecent();
    } else {
      log(errorMsg || 'Falha na análise.', 'bad');
      await sleep(900);
      state.scanning = false;
      showForm();
      showError(errorMsg || 'Não foi possível concluir a análise.');
    }
  }

  /* ------------------------------------------------------------------ */
  /* Dashboard                                                           */
  /* ------------------------------------------------------------------ */
  function statusTone(code) {
    if (code >= 500) return 'bad';
    if (code >= 400) return 'warn';
    if (code >= 300) return 'blue';
    return 'ok';
  }

  const CHECK_GUIDANCE = {
    latency: {
      what: 'O TTFB (Time to First Byte) mede o tempo entre o início da requisição e o recebimento do primeiro byte da resposta do servidor.',
      objective: 'Avaliar a rapidez com que o servidor começa a responder e identificar possíveis gargalos de rede, processamento, cache ou infraestrutura.',
    },
    https_redirect: {
      what: 'Verifica se uma visita feita por HTTP é encaminhada automaticamente para a versão HTTPS do endereço.',
      objective: 'Garantir que o acesso utilize uma conexão criptografada, reduzindo o risco de interceptação e alteração do tráfego.',
    },
    tls_cert: {
      what: 'Analisa o certificado SSL/TLS apresentado pelo servidor, incluindo identidade, emissor, validade e parâmetros da conexão.',
      objective: 'Confirmar que o site pode estabelecer uma conexão criptografada confiável e que o certificado corresponde ao domínio acessado.',
    },
    hsts: {
      what: 'Verifica o cabeçalho Strict-Transport-Security, que informa ao navegador por quanto tempo deve acessar o domínio exclusivamente por HTTPS.',
      objective: 'Evitar que o navegador volte a utilizar HTTP e reduzir ataques de downgrade e SSL stripping.',
    },
    csp: {
      what: 'Examina a política Content-Security-Policy, que define quais origens e tipos de conteúdo o navegador pode carregar ou executar.',
      objective: 'Limitar a execução de conteúdo não autorizado e reduzir o impacto de ataques de injeção e Cross-Site Scripting (XSS).',
    },
    xfo: {
      what: 'Verifica as proteções contra carregamento do site dentro de frames ou iframes de outras páginas, por meio de X-Frame-Options ou frame-ancestors na CSP.',
      objective: 'Dificultar ataques de clickjacking, nos quais uma página maliciosa tenta induzir o usuário a clicar em elementos sobrepostos.',
    },
    xcto: {
      what: 'Verifica o cabeçalho X-Content-Type-Options e se ele utiliza o valor nosniff.',
      objective: 'Impedir que o navegador tente adivinhar o tipo de um arquivo e o interprete de maneira diferente do Content-Type informado.',
    },
    referrer: {
      what: 'Analisa o cabeçalho Referrer-Policy, responsável por controlar quais informações da página de origem são enviadas em navegações e requisições.',
      objective: 'Reduzir o vazamento de caminhos, parâmetros ou outros dados presentes na URL para sites de terceiros.',
    },
    disclosure: {
      what: 'Analisa os cabeçalhos de resposta para identificar se o servidor revela o nome ou a versão de tecnologias utilizadas, como servidor HTTP, framework ou plataforma.',
      objective: 'Reduzir a exposição de informações que podem facilitar o reconhecimento da infraestrutura por terceiros e apoiar uma configuração mais discreta do servidor.',
    },
    dns: {
      what: 'Consulta o DNS para descobrir os endereços IP associados ao domínio informado e verificar se o destino pode ser resolvido.',
      objective: 'Confirmar que o domínio aponta para um destino válido e permitir que o scanner se conecte ao servidor correto.',
    },
    request: {
      what: 'Realiza uma requisição HTTP/HTTPS real ao endereço analisado e observa a resposta recebida do servidor.',
      objective: 'Obter o código HTTP, os cabeçalhos e os dados básicos necessários para executar as verificações de segurança e desempenho.',
    },
  };

  const CHECK_GUIDANCE_ALIASES = {
    redirect: 'https_redirect',
    https: 'https_redirect',
    tls: 'tls_cert',
    certificate: 'tls_cert',
    'x-frame-options': 'xfo',
    clickjacking: 'xfo',
    mime: 'xcto',
    'mime-sniffing': 'xcto',
    'content-security-policy': 'csp',
    'strict-transport-security': 'hsts',
    'referrer-policy': 'referrer',
  };

  function getCheckGuidance(check) {
    const rawId = String(check.id || '').toLowerCase();
    const normalizedId = CHECK_GUIDANCE_ALIASES[rawId] || rawId;
    const known = CHECK_GUIDANCE[normalizedId];
    if (known) return known;
    const name = check.name || 'este controle de segurança';
    return {
      what: check.explanation || `Esta verificação avalia o comportamento e a configuração relacionados a ${name}.`,
      objective: `Identificar se ${name} está configurado adequadamente e apontar condições que possam afetar a segurança, a privacidade ou a confiabilidade do site.`,
    };
  }

  function checkCard(c, i) {
    const tone = toneOf(c.status);
    const open = !!state.settings.expandAll;
    const st = STATUS[c.status] || { icon: 'fa-circle-question', label: 'Não classificado' };
    const guidance = getCheckGuidance(c);
    const detailId = `check-detail-${String(c.id || i).replace(/[^a-zA-Z0-9_-]/g, '-')}`;
    return `
    <article class="check glass tone-${tone} ${open ? 'open' : ''}" data-status="${c.status}" data-id="${esc(c.id)}" style="animation-delay:${Math.min(i, 10) * 70}ms">
      <button type="button" class="check-head" aria-expanded="${open}" aria-controls="${detailId}">
        <span class="check-ico"><i class="fa-solid ${st.icon}"></i></span>
        <span class="min-w-0 flex-1">
          <span class="flex flex-wrap items-center gap-2">
            <span class="font-semibold text-[15px] sm:text-base text-white">${esc(c.name)}</span>
            <span class="pill">${st.label}</span>
          </span>
        </span>
        <i class="fa-solid fa-chevron-down chev"></i>
      </button>
      <div id="${detailId}" class="collapse" ${open ? '' : 'hidden'}><div>
        <div class="check-detail-content">
          <section class="check-result-panel">
            <div class="sec-title"><i class="fa-solid fa-magnifying-glass"></i> Resultado encontrado</div>
            <div class="found-chip">${esc(c.found || 'Nenhum resultado detalhado foi registrado.')}</div>
            ${c.value ? `<div class="check-technical-value"><span>Valor técnico</span><code>${esc(c.value)}</code></div>` : ''}
          </section>
          <div class="check-guidance-grid">
            <section class="check-guidance-card">
              <div class="check-guidance-heading"><span class="check-guidance-icon"><i class="fa-solid fa-book-open"></i></span><h4>O que é?</h4></div>
              <p>${esc(guidance.what)}</p>
            </section>
            <section class="check-guidance-card">
              <div class="check-guidance-heading"><span class="check-guidance-icon"><i class="fa-solid fa-bullseye"></i></span><h4>Para que serve?</h4></div>
              <p>${esc(guidance.objective)}</p>
            </section>
          </div>
          <section class="check-remediation-panel">
            <div class="sec-title ${c.status === 'pass' ? 'text-neon-green' : 'text-neon-amber'}"><i class="fa-solid fa-wrench"></i> Orientação prática</div>
            <p class="text-sm leading-relaxed text-slate-300">${esc(c.remediation || 'Não há orientação adicional registrada para esta verificação.')}</p>
            ${c.snippet ? `<div class="codebox"><button class="copy-btn" data-copy="${esc(c.id)}"><i class="fa-regular fa-copy mr-1"></i>Copiar</button><pre><code>${esc(c.snippet)}</code></pre></div>` : ''}
          </section>
        </div>
      </div></div>
    </article>`;
  }

  const HEADER_GUIDANCE = {
    'strict-transport-security': {
      what: 'É o cabeçalho HSTS. Ele informa ao navegador que o domínio deve ser acessado por HTTPS durante o período indicado.',
      objective: 'Forçar conexões seguras em visitas futuras e reduzir ataques de downgrade e SSL stripping.',
    },
    'content-security-policy': {
      what: 'Define regras sobre as origens e os tipos de recursos que o navegador pode carregar ou executar na página.',
      objective: 'Reduzir a possibilidade de execução de scripts e conteúdos injetados, incluindo ataques XSS.',
    },
    'x-frame-options': {
      what: 'Controla se a página pode ser exibida dentro de frames ou iframes em outros sites.',
      objective: 'Ajudar a impedir ataques de clickjacking e sobreposição enganosa de interfaces.',
    },
    'x-content-type-options': {
      what: 'Indica ao navegador que não deve tentar inferir um tipo de conteúdo diferente daquele informado pelo servidor.',
      objective: 'Evitar interpretações inesperadas de arquivos e reduzir riscos relacionados a MIME sniffing.',
    },
    'referrer-policy': {
      what: 'Define quais informações da URL de origem podem ser enviadas no cabeçalho Referer durante navegações e requisições.',
      objective: 'Limitar o compartilhamento de caminhos, parâmetros e informações potencialmente sensíveis com terceiros.',
    },
    'permissions-policy': {
      what: 'Controla o acesso da página e de conteúdos incorporados a recursos do navegador, como câmera, microfone e geolocalização.',
      objective: 'Restringir recursos que não são necessários para o funcionamento do site e reduzir sua superfície de exposição.',
    },
    'server': {
      what: 'Pode identificar o software do servidor HTTP que respondeu à requisição.',
      objective: 'Permitir a identificação de exposição desnecessária de tecnologias ou versões da infraestrutura.',
    },
    'x-powered-by': {
      what: 'É um cabeçalho que algumas plataformas usam para indicar a tecnologia ou o framework da aplicação.',
      objective: 'Identificar informações tecnológicas que podem ser removidas para reduzir reconhecimento da stack pelo público.',
    },
    'content-type': {
      what: 'Informa ao navegador o tipo de mídia e, quando aplicável, a codificação do conteúdo retornado.',
      objective: 'Garantir que a resposta seja interpretada corretamente e evitar ambiguidades sobre o formato do conteúdo.',
    },
    'cache-control': {
      what: 'Define diretivas que controlam como navegadores e caches intermediários armazenam e reutilizam uma resposta.',
      objective: 'Equilibrar desempenho e privacidade, evitando armazenamento inadequado de conteúdo sensível.',
    },
    'location': {
      what: 'Indica o endereço de destino associado a uma resposta de redirecionamento.',
      objective: 'Permitir a conferência do destino para o qual o navegador será encaminhado.',
    },
    'set-cookie': {
      what: 'Instrui o navegador a armazenar um cookie enviado pelo servidor, possivelmente com atributos de segurança.',
      objective: 'Permitir a análise de atributos como Secure, HttpOnly e SameSite para proteger sessões e preferências.',
    },
    'access-control-allow-origin': {
      what: 'Faz parte do mecanismo CORS e informa quais origens podem ler respostas de recursos do servidor.',
      objective: 'Restringir o compartilhamento entre origens aos sites que realmente precisam de acesso.',
    },
    'cross-origin-opener-policy': {
      what: 'Define como o contexto de navegação deve ser isolado em relação a janelas e abas de outras origens.',
      objective: 'Reduzir interações entre contextos de origens diferentes e fortalecer o isolamento do navegador.',
    },
    'cross-origin-embedder-policy': {
      what: 'Controla se a página pode carregar recursos de outras origens que não autorizem explicitamente sua incorporação.',
      objective: 'Ajudar a criar um contexto isolado e limitar carregamento de recursos cross-origin não autorizados.',
    },
    'cross-origin-resource-policy': {
      what: 'Indica quais origens podem incorporar a resposta como recurso.',
      objective: 'Reduzir o uso não autorizado de recursos do site por páginas de outras origens.',
    },
    'accept-ch': {
      what: 'Indica quais informações de Client Hints o servidor solicita que o navegador envie em requisições futuras, como dados de plataforma ou características do dispositivo.',
      objective: 'Entender quais metadados do cliente podem ser compartilhados e como o servidor adapta suas respostas.',
    },
    'accept-ch-lifetime': {
      what: 'É um cabeçalho legado associado à duração da preferência de Client Hints solicitada pelo servidor.',
      objective: 'Identificar configurações antigas de negociação de informações do cliente e avaliar se ainda são necessárias.',
    },
    'alt-svc': {
      what: 'Anuncia serviços alternativos pelos quais o mesmo recurso pode ser acessado, incluindo endpoints e protocolos como HTTP/3.',
      objective: 'Permitir que clientes descubram opções de transporte alternativas e avaliar a configuração de protocolos de conexão.',
    },
    'cf-cache-status': {
      what: 'É um cabeçalho de diagnóstico da Cloudflare que informa se a resposta veio do cache ou precisou ser buscada na origem.',
      objective: 'Ajudar a entender o comportamento do cache e identificar oportunidades de melhoria de desempenho.',
    },
    'cf-ray': {
      what: 'Identifica uma requisição processada pela rede Cloudflare e pode indicar o ponto de presença que a atendeu.',
      objective: 'Facilitar a correlação e investigação de requisições nos registros e ferramentas de diagnóstico do provedor.',
    },
    'connection': {
      what: 'É um cabeçalho de controle de conexão usado para indicar opções de comunicação entre os participantes de uma conexão HTTP.',
      objective: 'Ajudar a diagnosticar o comportamento da conexão e a compatibilidade do transporte utilizado.',
    },
    'date': {
      what: 'Registra a data e a hora em que a mensagem de resposta foi gerada pelo servidor.',
      objective: 'Fornecer referência temporal para diagnóstico, sincronização e análise de cache.',
    },
    'etag': {
      what: 'É um identificador de versão de uma representação do recurso, utilizado em validações condicionais de cache.',
      objective: 'Permitir que o navegador verifique se um recurso mudou e evite transferências desnecessárias.',
    },
    'origin-agent-cluster': {
      what: 'Solicita que o navegador agrupe o contexto de agente da página por origem, contribuindo para o isolamento entre sites.',
      objective: 'Fortalecer o isolamento de memória e reduzir interações indesejadas entre documentos de origens diferentes.',
    },
    'content-security-policy-report-only': {
      what: 'Define uma política CSP em modo de relatório: violações são observadas e reportadas, mas não bloqueadas por essa política.',
      objective: 'Testar regras de segurança e identificar conteúdos incompatíveis antes de aplicar uma política de bloqueio.',
    },
    'reporting-endpoints': {
      what: 'Associa nomes de grupos de relatório a endpoints que podem receber relatórios produzidos pelo navegador.',
      objective: 'Permitir o recebimento e a investigação centralizada de eventos e violações reportáveis.',
    },
    'server-timing': {
      what: 'Expõe métricas de tempo de processamento e etapas internas da resposta que podem ser lidas por ferramentas de desenvolvimento.',
      objective: 'Apoiar o diagnóstico de desempenho, identificando etapas do servidor que contribuem para a latência.',
    },
    'transfer-encoding': {
      what: 'Descreve uma codificação aplicada ao corpo da mensagem HTTP durante a transferência, como o modo chunked em HTTP/1.1.',
      objective: 'Ajudar a interpretar como a resposta foi transportada e diagnosticar compatibilidade do protocolo.',
    },
    'vary': {
      what: 'Indica quais cabeçalhos da requisição influenciam a representação da resposta armazenada em cache.',
      objective: 'Evitar que caches entreguem uma variante incorreta do recurso e manter o comportamento de cache consistente.',
    },
    'via': {
      what: 'Registra informações sobre proxies ou intermediários pelos quais a mensagem HTTP passou.',
      objective: 'Ajudar a rastrear o caminho da resposta e identificar intermediários envolvidos na comunicação.',
    },
    'x-amz-cf-id': {
      what: 'É um identificador de requisição associado à distribuição Amazon CloudFront.',
      objective: 'Facilitar a correlação de uma solicitação com registros e ferramentas de diagnóstico do CloudFront.',
    },
    'x-amz-cf-pop': {
      what: 'Identifica o ponto de presença do CloudFront que atendeu à requisição.',
      objective: 'Ajudar a entender a localização do ponto de entrega e investigar latência ou roteamento.',
    },
    'x-api-server-segment': {
      what: 'É um cabeçalho específico da aplicação ou do provedor que informa um segmento interno de atendimento da API.',
      objective: 'Apoiar diagnóstico e rastreamento de requisições entre componentes da infraestrutura.',
    },
    'x-aspnet-version': {
      what: 'É um cabeçalho legado que pode revelar a versão do ASP.NET utilizada pela aplicação.',
      objective: 'Identificar exposição de detalhes da plataforma que podem ser removidos para reduzir reconhecimento da tecnologia.',
    },
    'x-cache': {
      what: 'É um cabeçalho usado por alguns servidores e caches intermediários para informar se a resposta foi obtida do cache.',
      objective: 'Ajudar a verificar o aproveitamento de cache e investigar oportunidades de desempenho.',
    },
    'x-d2id': {
      what: 'É um identificador específico do serviço ou da aplicação, normalmente utilizado para correlacionar uma requisição.',
      objective: 'Apoiar a investigação de requisições nos registros internos do provedor.',
    },
    'x-dns-prefetch-control': {
      what: 'Controla se o navegador pode realizar antecipadamente a resolução DNS de domínios citados na página.',
      objective: 'Permitir o ajuste entre otimização de carregamento e controle de consultas DNS antecipadas.',
    },
    'x-download-options': {
      what: 'É um cabeçalho legado, associado principalmente ao Internet Explorer, que pode impedir a abertura direta de downloads no contexto do site.',
      objective: 'Reduzir determinados riscos relacionados à abertura de arquivos baixados em navegadores que reconhecem essa diretiva.',
    },
    'x-envoy-upstream-service-time': {
      what: 'Informa o tempo de processamento observado por um proxy Envoy ao encaminhar a requisição ao serviço de origem.',
      objective: 'Ajudar a identificar quanto da latência está associado ao processamento do serviço upstream.',
    },
    'x-permitted-cross-domain-policies': {
      what: 'Controla a disponibilidade de políticas de acesso entre domínios para clientes legados como Adobe Flash e Acrobat.',
      objective: 'Restringir políticas cross-domain desnecessárias em aplicações que ainda sejam compatíveis com esses clientes.',
    },
    'x-request-device-id': {
      what: 'É um identificador específico da aplicação ou do provedor associado ao dispositivo que realizou a requisição.',
      objective: 'Apoiar a correlação de eventos e o diagnóstico de sessões ou dispositivos no serviço.',
    },
    'x-request-id': {
      what: 'É um identificador de correlação atribuído a uma requisição para rastreá-la entre componentes do sistema.',
      objective: 'Facilitar a busca de logs e a investigação de erros ou lentidão em serviços distribuídos.',
    },
    'x-xss-protection': {
      what: 'É um cabeçalho legado relacionado a filtros de XSS de alguns navegadores antigos; seu suporte foi descontinuado em navegadores modernos.',
      objective: 'Identificar configurações antigas de proteção contra XSS. A defesa atual deve priorizar uma CSP bem configurada e saída devidamente escapada.',
    },
  };

  function headerGuidance(name) {
    const key = String(name || '').toLowerCase();
    return HEADER_GUIDANCE[key] || {
      what: `É um cabeçalho HTTP chamado ${name}. Cabeçalhos de resposta transportam metadados sobre a resposta e orientações para o navegador ou para sistemas intermediários.`,
      objective: `Entender a informação fornecida por ${name} e avaliar se ela é necessária, correta e compatível com a configuração esperada do site.`,
    };
  }

  function headerAccordion(name, value, index) {
    const guidance = headerGuidance(name);
    const renderedValue = Array.isArray(value) ? value.join(', ') : String(value ?? '');
    return `<details class="tech-accordion header-accordion" style="animation-delay:${Math.min(index, 12) * 35}ms">
      <summary>
        <span class="tech-accordion-summary-title"><i class="fa-solid fa-code"></i><strong>${esc(name)}</strong></span>
        <span class="tech-accordion-summary-action">Ver resultado <i class="fa-solid fa-chevron-down"></i></span>
      </summary>
      <div class="tech-accordion-body">
        <div class="tech-detail-block"><div class="tech-detail-label">Resultado encontrado</div><div class="tech-result-box">${esc(renderedValue || 'Valor vazio')}</div></div>
        <div class="tech-detail-block"><div class="tech-detail-label">O que é este cabeçalho?</div><p>${esc(guidance.what)}</p></div>
        <div class="tech-detail-block"><div class="tech-detail-label">Objetivo</div><p>${esc(guidance.objective)}</p></div>
      </div>
    </details>`;
  }

  function technicalAccordion({ icon, title, result, what, objective }) {
    return `<details class="tech-accordion">
      <summary>
        <span class="tech-accordion-summary-title"><i class="fa-solid ${icon}"></i><strong>${esc(title)}</strong></span>
        <span class="tech-accordion-summary-action">Ver detalhes <i class="fa-solid fa-chevron-down"></i></span>
      </summary>
      <div class="tech-accordion-body">
        <div class="tech-detail-block"><div class="tech-detail-label">Resultado encontrado</div><div class="tech-result-content">${result}</div></div>
        <div class="tech-detail-block"><div class="tech-detail-label">O que é?</div><p>${esc(what)}</p></div>
        <div class="tech-detail-block"><div class="tech-detail-label">Objetivo</div><p>${esc(objective)}</p></div>
      </div>
    </details>`;
  }

  function detailStatus(check) {
    const status = STATUS[check.status] || { icon: 'fa-circle-question', label: 'Não classificado' };
    const tone = toneOf(check.status);
    return `<span class="metric-detail-status tone-${tone}"><i class="fa-solid ${status.icon}"></i>${status.label}</span>`;
  }

  function metricDetailRow(check, includeRemediation = false) {
    return `<article class="metric-detail-row">
      <div class="metric-detail-row-head">
        <strong>${esc(check.name || 'Verificação')}</strong>
        ${detailStatus(check)}
      </div>
      <p>${esc(check.found || 'Sem descrição registrada.')}</p>
      ${includeRemediation && check.remediation ? `<div class="metric-detail-remediation"><span>Orientação</span><p>${esc(check.remediation)}</p></div>` : ''}
    </article>`;
  }

  function metricInfoGrid(items) {
    return `<dl class="metric-info-grid">${items.map(([label, value]) => `<div><dt>${esc(label)}</dt><dd>${esc(value ?? '—')}</dd></div>`).join('')}</dl>`;
  }

  function closeMetricDetail(restoreFocus = true) {
    const modal = $('#metric-detail-modal');
    if (!modal) return;
    modal.remove();
    document.body.classList.remove('metric-modal-open');
    const trigger = state.metricModalTrigger;
    state.metricModalTrigger = null;
    if (restoreFocus && trigger && trigger.isConnected) trigger.focus();
  }

  function openMetricDetail(kind) {
    const r = state.result;
    if (!r) return;
    closeMetricDetail(false);
    const checks = Array.isArray(r.checks) ? r.checks : [];
    const passed = checks.filter((c) => c.status === 'pass');
    const warnings = checks.filter((c) => c.status === 'warn');
    const failed = checks.filter((c) => c.status === 'fail');
    const latencySelected = !Array.isArray(r.selectedTests) || r.selectedTests.includes('latency');
    const httpsTlsSelected = !Array.isArray(r.selectedTests) || r.selectedTests.includes('https_tls');
    const latency = r.latency || { samples: [], avg: null, min: null, max: null };
    const tls = r.tls || {};
    let title = '';
    let eyebrow = 'Detalhes da métrica';
    let icon = 'fa-circle-info';
    let intro = '';
    let content = '';

    if (kind === 'tests') {
      title = 'Total de testes realizados';
      eyebrow = 'Resumo da análise';
      icon = 'fa-list-check';
      intro = `A análise concluiu ${checks.length} ${checks.length === 1 ? 'verificação' : 'verificações'}. Cada item abaixo mostra o resultado individual registrado pelo scanner.`;
      const total = checks.length || 1;
      const percent = (n) => checks.length ? `${(n / total * 100).toFixed(1).replace('.', ',')}%` : '0%';
      content = `<div class="metric-detail-counts">
        <div class="tone-ok"><strong>${passed.length}</strong><span>Positivos · ${percent(passed.length)}</span></div>
        <div class="tone-warn"><strong>${warnings.length}</strong><span>Alertas · ${percent(warnings.length)}</span></div>
        <div class="tone-bad"><strong>${failed.length}</strong><span>Falhas · ${percent(failed.length)}</span></div>
      </div>
      <div class="metric-detail-section-title">Todos os testes realizados</div>
      <div class="metric-detail-list">${checks.length ? checks.map((c) => metricDetailRow(c)).join('') : '<p class="metric-detail-empty">Nenhuma verificação foi registrada nesta análise.</p>'}</div>`;
    } else if (kind === 'latency') {
      title = 'Tempo de resposta';
      eyebrow = 'Desempenho';
      icon = 'fa-gauge-high';
      intro = 'Mede quanto tempo o site leva para começar a responder às requisições do scanner. Essa métrica ajuda a identificar lentidão e variações na experiência de acesso.';
      const samples = Array.isArray(latency.samples) ? latency.samples : [];
      content = `${metricInfoGrid([
        ['Média', latencySelected && latency.avg !== null ? `${latency.avg} ms` : latencySelected ? 'Sem amostras' : 'Não executado'],
        ['Menor tempo', latencySelected && latency.min !== null ? `${latency.min} ms` : '—'],
        ['Maior tempo', latencySelected && latency.max !== null ? `${latency.max} ms` : '—'],
        ['Amostras', latencySelected ? String(samples.length) : '—'],
      ])}${samples.length ? `<div class="metric-detail-section-title">Tempos registrados</div><div class="metric-sample-list">${samples.map((ms, i) => `<span><small>Amostra ${i + 1}</small><strong>${esc(ms)} ms</strong></span>`).join('')}</div>` : ''}${!latencySelected ? '<p class="metric-detail-note">A verificação de latência não foi selecionada para esta análise.</p>' : ''}`;
    } else if (kind === 'http') {
      title = 'Status HTTP';
      eyebrow = 'Resposta do servidor';
      icon = 'fa-server';
      intro = 'É o código devolvido pelo servidor ao receber a requisição. Ele informa se o acesso foi bem-sucedido, redirecionado ou encontrou algum problema, ajudando a diagnosticar disponibilidade e configuração.';
      const response = r.response || {};
      const redirects = Array.isArray(r.target?.redirectChain) ? r.target.redirectChain : [];
      content = `${metricInfoGrid([
        ['Código HTTP', `${response.status ?? '—'} ${response.statusText || ''}`.trim()],
        ['Protocolo', response.httpProtocol || '—'],
        ['Servidor', response.server || 'Não informado'],
        ['Endereço IP', (r.target?.ips || [])[0] || '—'],
        ['Redirecionamentos', String(Math.max(0, redirects.length - 1))],
        ['URL final', r.target?.finalUrl || '—'],
      ])}${redirects.length > 1 ? `<div class="metric-detail-section-title">Caminho dos redirecionamentos</div><div class="metric-detail-list">${redirects.map((hop, i) => `<article class="metric-detail-row"><div class="metric-detail-row-head"><strong>Etapa ${i + 1}</strong><span class="metric-detail-status tone-${statusTone(hop.status)}">HTTP ${esc(hop.status)}</span></div><p class="break-all">${esc(hop.url)}</p></article>`).join('')}</div>` : ''}`;
    } else if (kind === 'tls') {
      title = 'Certificado TLS';
      eyebrow = 'Criptografia da conexão';
      icon = 'fa-certificate';
      intro = 'Verifica a identidade do site e a validade da conexão criptografada. Um certificado válido e um protocolo atualizado ajudam a proteger os dados durante o tráfego entre o navegador e o servidor.';
      if (!httpsTlsSelected) {
        content = '<p class="metric-detail-note">A verificação HTTPS &amp; TLS não foi selecionada nesta análise.</p>';
      } else if (!r.target?.isHttps) {
        content = '<p class="metric-detail-note">O endereço final utiliza HTTP, portanto não há certificado TLS em uso nesta conexão.</p>';
      } else if (tls.error) {
        content = `<p class="metric-detail-note is-alert">Não foi possível concluir a verificação TLS: ${esc(tls.error)}</p>`;
      } else {
        content = `${metricInfoGrid([
          ['Validação', tls.authorized ? 'Certificado válido' : 'Certificado inválido'],
          ['Protocolo', tls.protocol || '—'],
          ['Cipher', tls.cipher || '—'],
          ['ALPN', tls.alpn || '—'],
          ['Emissor', tls.issuer || '—'],
          ['Assunto', tls.subject || '—'],
          ['Válido de', tls.validFrom ? fmtDate(tls.validFrom) : '—'],
          ['Válido até', tls.validTo ? fmtDate(tls.validTo) : '—'],
          ['Dias restantes', Number.isFinite(tls.daysRemaining) ? String(tls.daysRemaining) : '—'],
        ])}${tls.authError ? `<p class="metric-detail-note is-alert">${esc(tls.authError)}</p>` : ''}`;
      }
    } else if (kind === 'alerts') {
      title = 'Alertas e falhas encontradas';
      eyebrow = 'Pontos que merecem atenção';
      icon = 'fa-triangle-exclamation';
      intro = 'Esta lista reúne somente verificações classificadas como alerta ou falha. Confira o que foi identificado e a orientação registrada para cada item.';
      const issues = [...failed, ...warnings];
      content = issues.length
        ? `<div class="metric-detail-counts compact"><div class="tone-warn"><strong>${warnings.length}</strong><span>Alertas</span></div><div class="tone-bad"><strong>${failed.length}</strong><span>Falhas</span></div></div><div class="metric-detail-list">${issues.map((c) => metricDetailRow(c, true)).join('')}</div>`
        : '<div class="metric-detail-empty"><i class="fa-solid fa-circle-check"></i><strong>Nenhum alerta ou falha encontrado</strong><span>As verificações realizadas foram aprovadas.</span></div>';
    }

    if (!title) return;
    state.metricModalTrigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const modal = document.createElement('div');
    modal.id = 'metric-detail-modal';
    modal.className = 'metric-modal-backdrop';
    modal.innerHTML = `<section class="metric-modal-panel" role="dialog" aria-modal="true" aria-labelledby="metric-modal-title" aria-describedby="metric-modal-intro" tabindex="-1">
      <div class="metric-modal-header">
        <div class="metric-modal-heading">
          <span class="metric-modal-icon"><i class="fa-solid ${icon}"></i></span>
          <div><div class="eyebrow">${esc(eyebrow)}</div><h2 id="metric-modal-title">${esc(title)}</h2></div>
        </div>
        <button type="button" class="metric-modal-close" data-metric-modal-close aria-label="Fechar janela"><i class="fa-solid fa-xmark"></i></button>
      </div>
      <p id="metric-modal-intro" class="metric-modal-intro">${esc(intro)}</p>
      <div class="metric-modal-content">${content}</div>
    </section>`;
    document.body.appendChild(modal);
    document.body.classList.add('metric-modal-open');
    const panel = $('.metric-modal-panel', modal);
    if (panel) panel.focus();
  }

  function renderResults() {
    const r = state.result;
    if (!r) { $('#results-root').classList.add('hidden'); $('#results-empty').classList.remove('hidden'); return; }
    state.renderedId = r.id;
    state.filter = 'all';
    $('#results-empty').classList.add('hidden');
    const root = $('#results-root');
    root.classList.remove('hidden');

    const checks = Array.isArray(r.checks) ? r.checks : [];
    const sum = {
      total: checks.length,
      passed: checks.filter((c) => c.status === 'pass').length,
      warnings: checks.filter((c) => c.status === 'warn').length,
      failed: checks.filter((c) => c.status === 'fail').length,
    };
    const savedTests = Array.isArray(r.selectedTests) ? r.selectedTests : AVAILABLE_TESTS;
    const latencySelected = savedTests.includes('latency');
    const httpsTlsSelected = savedTests.includes('https_tls');
    const lat = r.latency;
    const latTone = !latencySelected ? 'blue' : lat.avg === null ? 'bad' : lat.avg <= 600 ? 'ok' : lat.avg <= 1500 ? 'warn' : 'bad';
    const stTone = statusTone(r.response.status);
    const alertsAndFailures = sum.warnings + sum.failed;
    const statusPercent = (count) => sum.total ? `${(count / sum.total * 100).toFixed(1).replace('.', ',')}%` : '0%';
    const alertsTone = sum.failed > 0 ? 'bad' : sum.warnings > 0 ? 'warn' : 'ok';
    const tlsd = r.tls;
    let certTone = 'bad', certValue = 'Sem HTTPS', certSub = 'Nenhum certificado em uso';
    if (!httpsTlsSelected) {
      certTone = 'blue'; certValue = 'Pulado'; certSub = 'Verificação HTTPS & TLS não executada';
    } else if (r.target.isHttps && tlsd && !tlsd.error) {
      if (!tlsd.authorized) { certValue = 'Inválido'; certSub = tlsd.authError || 'Falha na validação'; }
      else {
        certTone = tlsd.daysRemaining < 15 ? 'warn' : 'ok';
        certValue = `${tlsd.daysRemaining}d`;
        certSub = `${tlsd.protocol || 'TLS'} · ${tlsd.issuer || 'emissor desconhecido'}`;
      }
    } else if (r.target.isHttps && httpsTlsSelected) { certValue = 'Erro'; certSub = (tlsd && tlsd.error) || 'Handshake falhou'; }

    const chain = r.target.redirectChain.map((h, i) => `
      <div class="flex items-center gap-3 py-1.5 text-sm"><span class="pill tone-${statusTone(h.status)}">${h.status}</span><span class="font-mono text-xs text-slate-300 break-all">${esc(h.url)}</span>${i < r.target.redirectChain.length - 1 ? '' : '<i class="fa-solid fa-flag-checkered text-neon-green ml-auto"></i>'}</div>`).join('');

    const responseHeaders = Object.entries(r.headers || {}).sort(([a], [b]) => a.localeCompare(b));
    const headerAccordions = responseHeaders.map(([name, value], i) => headerAccordion(name, value, i)).join('');

    const tlsKv = !httpsTlsSelected
      ? '<p class="text-sm text-slate-400">Verificação HTTPS & TLS não selecionada nesta análise.</p>'
      : tlsd && !tlsd.error ? `
      <dl class="kv">
        <dt>Protocolo</dt><dd>${esc(tlsd.protocol || '—')}</dd>
        <dt>Cipher</dt><dd>${esc(tlsd.cipher || '—')}</dd>
        <dt>ALPN</dt><dd>${esc(tlsd.alpn || 'http/1.1')}</dd>
        <dt>Assunto</dt><dd>${esc(tlsd.subject || '—')}</dd>
        <dt>Emissor</dt><dd>${esc(tlsd.issuer || '—')}</dd>
        <dt>Válido de</dt><dd>${tlsd.validFrom ? esc(fmtDate(tlsd.validFrom)) : '—'}</dd>
        <dt>Válido até</dt><dd>${tlsd.validTo ? esc(fmtDate(tlsd.validTo)) : '—'}</dd>
        <dt>SAN</dt><dd>${esc((tlsd.altNames || []).join(', ') || '—')}</dd>
      </dl>` : `<p class="text-sm text-slate-400">${r.target.isHttps ? esc((tlsd && tlsd.error) || 'Sem dados de TLS.') : 'O alvo final não usa HTTPS.'}</p>`;

    const counts = { all: checks.length, fail: sum.failed, warn: sum.warnings, pass: sum.passed };
    const order = { fail: 0, warn: 1, pass: 2 };
    const sorted = [...checks].sort((a, b) => order[a.status] - order[b.status]);

    root.innerHTML = `
    <!-- Cabeçalho -->
    <div class="flex flex-wrap items-start justify-between gap-5 mb-8 view-enter">
      <div class="min-w-0">
        <div class="eyebrow">Dashboard de resultados</div>
        <h2 class="page-title break-all">${esc(r.target.hostname)}</h2>
        <div class="mt-2 text-sm text-slate-400 flex flex-wrap gap-x-5 gap-y-1">
          <span class="font-mono break-all"><i class="fa-solid fa-link mr-1.5"></i>${esc(r.target.finalUrl)}</span>
          <span><i class="fa-regular fa-clock mr-1.5"></i>${esc(fmtDate(r.scannedAt))}</span>
          <span><i class="fa-solid fa-stopwatch mr-1.5"></i>análise em ${(r.durationMs / 1000).toFixed(1)} s</span>
        </div>
      </div>
      <div class="flex flex-wrap gap-3">
        <button class="btn-ghost" data-action="export"><i class="fa-solid fa-file-arrow-down"></i> Exportar JSON</button>
        <button class="btn-primary !py-3" data-action="rescan"><i class="fa-solid fa-rotate"></i><span>Escanear novamente</span></button>
      </div>
    </div>

    <!-- Total de testes + métricas -->
    <div class="grid gap-5 lg:grid-cols-12">
      <button type="button" class="metric-detail-trigger glass lift p-7 lg:col-span-4 tone-blue flex flex-col" data-metric-detail="tests" aria-haspopup="dialog" aria-label="Abrir detalhes dos ${sum.total} testes realizados">
        <div class="flex items-center justify-between mb-2">
          <div class="metric-label">Total de testes realizados</div>
          <span class="metric-count-badge" aria-label="${sum.total} testes">${sum.total}</span>
        </div>
        <div class="gauge-wrap mt-2">
          <canvas id="gauge-canvas" role="img" aria-label="Gráfico de distribuição entre testes positivos, alertas e falhas"></canvas>
          <div class="gauge-center"><div class="gauge-num" id="gauge-num">0</div><div class="text-slate-400 text-sm mt-1">testes realizados</div></div>
        </div>
        <div class="grid grid-cols-3 gap-2 mt-auto pt-5 text-center">
          <div class="glass-inner py-2.5 tone-ok"><div class="text-xl font-bold t-color">${sum.passed}</div><div class="text-[11px] text-slate-400">Positivos</div><div class="metric-mini-percent">${statusPercent(sum.passed)}</div></div>
          <div class="glass-inner py-2.5 tone-warn"><div class="text-xl font-bold t-color">${sum.warnings}</div><div class="text-[11px] text-slate-400">Alertas</div><div class="metric-mini-percent">${statusPercent(sum.warnings)}</div></div>
          <div class="glass-inner py-2.5 tone-bad"><div class="text-xl font-bold t-color">${sum.failed}</div><div class="text-[11px] text-slate-400">Falhas</div><div class="metric-mini-percent">${statusPercent(sum.failed)}</div></div>
        </div>
        <span class="metric-card-hint"><i class="fa-regular fa-circle-question"></i> Clique para ver todos os testes</span>
      </button>

      <div class="lg:col-span-8 grid gap-5 sm:grid-cols-2">
        <button type="button" class="metric-detail-trigger glass lift p-6 tone-${latTone}" data-metric-detail="latency" aria-haspopup="dialog" aria-label="Ver detalhes sobre tempo de resposta">
          <div class="flex items-center justify-between"><div class="metric-label">Tempo de resposta</div><span class="metric-ico"><i class="fa-solid fa-gauge-high"></i></span></div>
          <div class="mt-3 flex items-end gap-2"><span class="metric-value" id="m-lat">0</span><span class="text-slate-400 mb-1.5">ms</span></div>
          <div class="metric-sub mt-1">${!latencySelected ? 'Teste de latência não selecionado' : lat.avg === null ? 'Sem amostras concluídas' : `média de ${lat.samples.length} amostra(s) · mín ${lat.min} · máx ${lat.max} ms`}</div>
          <div class="mt-3 h-[64px]"><canvas id="lat-canvas"></canvas></div>
          <span class="metric-card-hint"><i class="fa-regular fa-circle-question"></i> Clique para entender esta métrica</span>
        </button>

        <button type="button" class="metric-detail-trigger glass lift p-6 tone-${stTone}" data-metric-detail="http" aria-haspopup="dialog" aria-label="Ver detalhes sobre status HTTP">
          <div class="flex items-center justify-between"><div class="metric-label">Status HTTP</div><span class="metric-ico"><i class="fa-solid fa-server"></i></span></div>
          <div class="mt-3 flex items-end gap-3"><span class="metric-value">${r.response.status}</span><span class="text-slate-300 mb-1.5">${esc(r.response.statusText)}</span></div>
          <div class="metric-sub mt-1">${r.target.redirectChain.length - 1} redirecionamento(s) · ${esc(r.response.httpProtocol)}</div>
          <div class="mt-4 flex flex-wrap gap-2">
            <span class="pill tone-blue"><i class="fa-solid fa-microchip"></i> ${esc(r.response.server || 'servidor oculto')}</span>
            <span class="pill tone-blue"><i class="fa-solid fa-network-wired"></i> ${esc((r.target.ips || [])[0] || '—')}</span>
          </div>
          <span class="metric-card-hint mt-4"><i class="fa-regular fa-circle-question"></i> Clique para entender esta métrica</span>
        </button>

        <button type="button" class="metric-detail-trigger glass lift p-6 tone-${alertsTone}" data-metric-detail="alerts" aria-haspopup="dialog" aria-label="Ver alertas e falhas encontradas">
          <div class="flex items-center justify-between"><div class="metric-label">Alertas e falhas encontradas</div><span class="metric-ico"><i class="fa-solid fa-triangle-exclamation"></i></span></div>
          <div class="mt-3"><span class="metric-value" id="m-alerts">0</span></div>
          <div class="metric-sub mt-1">${sum.warnings} alerta(s) · ${sum.failed} falha(s)</div>
          <span class="metric-card-hint mt-4"><i class="fa-regular fa-circle-question"></i> Clique para ver os detalhes</span>
        </button>

        <button type="button" class="metric-detail-trigger glass lift p-6 tone-${certTone}" data-metric-detail="tls" aria-haspopup="dialog" aria-label="Ver detalhes sobre certificado TLS">
          <div class="flex items-center justify-between"><div class="metric-label">Certificado TLS</div><span class="metric-ico"><i class="fa-solid fa-certificate"></i></span></div>
          <div class="mt-3"><span class="metric-value">${esc(certValue)}</span></div>
          <div class="metric-sub mt-1">${esc(certSub)}</div>
          <div class="mt-4 text-[13px] text-slate-400">${!httpsTlsSelected ? 'Não executado nesta análise.' : tlsd && tlsd.validTo && tlsd.authorized ? `Válido até ${esc(fmtDate(tlsd.validTo))}` : 'Verifique o diagnóstico de TLS abaixo.'}</div>
          <span class="metric-card-hint mt-4"><i class="fa-regular fa-circle-question"></i> Clique para entender esta métrica</span>
        </button>
      </div>
    </div>

    <!-- Diagnóstico -->
    <div class="mt-10 flex flex-wrap items-end justify-between gap-4">
      <div><div class="eyebrow">Diagnóstico detalhado</div><h3 class="text-2xl font-bold tracking-tight">Resultado de cada teste</h3></div>
      <div class="tabs" role="tablist">
        <button class="tab active" data-filter="all">Todos <span class="n">${counts.all}</span></button>
        <button class="tab" data-filter="fail"><i class="fa-solid fa-xmark text-neon-red"></i> Falhas <span class="n">${counts.fail}</span></button>
        <button class="tab" data-filter="warn"><i class="fa-solid fa-triangle-exclamation text-neon-amber"></i> Alertas <span class="n">${counts.warn}</span></button>
        <button class="tab" data-filter="pass"><i class="fa-solid fa-check text-neon-green"></i> Aprovados <span class="n">${counts.pass}</span></button>
      </div>
    </div>
    <div id="checks" class="mt-5 flex flex-col gap-4">${sorted.map(checkCard).join('')}</div>
    <div id="checks-empty" class="hidden glass p-8 mt-4 text-center text-slate-400">Nenhum teste nesta categoria.</div>

    <!-- Detalhes técnicos -->
    <div class="mt-10 mb-2"><div class="eyebrow">Detalhes técnicos</div><h3 class="text-2xl font-bold tracking-tight">Dados brutos da análise</h3><p class="text-sm text-slate-400 mt-2">Abra cada item para consultar o resultado, entender o dado e conhecer sua finalidade.</p></div>
    <div class="tech-accordion-grid mt-5">
      ${technicalAccordion({
        icon: 'fa-route',
        title: 'Cadeia de redirecionamento',
        result: chain || '<p class="text-sm text-slate-400">Nenhum redirecionamento foi registrado.</p>',
        what: 'É a sequência de respostas HTTP que direciona o navegador de um endereço para outro até chegar à URL final.',
        objective: 'Identificar destinos intermediários, redirecionamentos desnecessários e confirmar se o tráfego é encaminhado para HTTPS quando esperado.',
      })}
      ${technicalAccordion({
        icon: 'fa-lock',
        title: 'Conexão TLS',
        result: tlsKv,
        what: 'É a camada de segurança que autentica o servidor e criptografa os dados trocados entre o cliente e o site.',
        objective: 'Conferir os parâmetros da conexão segura, a identidade do certificado e seu período de validade.',
      })}
    </div>
    <section class="tech-headers-section mt-5">
      <div class="tech-headers-heading"><div><div class="eyebrow">Cabeçalhos HTTP</div><h4><i class="fa-solid fa-list"></i> Headers de resposta</h4></div><span>${responseHeaders.length} item(ns)</span></div>
      <div class="tech-header-list">${headerAccordions || '<p class="tech-no-headers">Nenhum cabeçalho de resposta foi registrado nesta análise.</p>'}</div>
    </section>`;

    // Animações após montar
    countUp($('#gauge-num', root), sum.total, 1200);
    if (lat.avg !== null) countUp($('#m-lat', root), lat.avg, 1200); else $('#m-lat', root).textContent = '—';
    countUp($('#m-alerts', root), alertsAndFailures, 900);
    drawCharts(r, sum);
  }

  function drawCharts(r, counts) {
    if (typeof Chart === 'undefined') return;
    Chart.defaults.font.family = "'Inter', sans-serif";
    Chart.defaults.color = '#6b7e90';
    if (state.charts.gauge) state.charts.gauge.destroy();
    if (state.charts.lat) state.charts.lat.destroy();

    const total = counts.total;
    const statusValues = total ? [counts.passed, counts.warnings, counts.failed] : [1];
    const statusColors = total ? [DASHBOARD_BLUE, '#e0a126', '#c04452'] : ['#e5ebf0'];
    state.charts.gauge = new Chart($('#gauge-canvas').getContext('2d'), {
      type: 'doughnut',
      data: {
        labels: total ? ['Positivos', 'Alertas', 'Falhas'] : ['Sem testes'],
        datasets: [{ data: statusValues, backgroundColor: statusColors, hoverBackgroundColor: statusColors, borderWidth: 0, borderRadius: 4, spacing: total ? 3 : 0, hoverOffset: 5 }],
      },
      options: {
        rotation: -90, circumference: 360, cutout: '78%', responsive: true, maintainAspectRatio: true,
        animation: { duration: 1300, easing: 'easeOutQuart' },
        plugins: {
          legend: { display: false },
          tooltip: {
            enabled: total > 0,
            callbacks: {
              label: (context) => {
                const value = context.parsed || 0;
                const pct = total ? (value / total * 100).toFixed(1).replace('.', ',') : '0';
                return ` ${context.label}: ${value} (${pct}%)`;
              },
            },
          },
        },
      },
    });

    if (r.latency && Array.isArray(r.latency.samples) && r.latency.samples.length) {
      const colors = r.latency.samples.map((ms) => (ms <= 600 ? DASHBOARD_BLUE : ms <= 1500 ? TONE_HEX.warn : TONE_HEX.bad));
      state.charts.lat = new Chart($('#lat-canvas').getContext('2d'), {
        type: 'bar',
        data: { labels: r.latency.samples.map((_, i) => `#${i + 1}`), datasets: [{ data: r.latency.samples, backgroundColor: colors.map((c) => c + 'cc'), borderColor: colors, borderWidth: 1, borderRadius: 6, maxBarThickness: 36 }] },
        options: {
          responsive: true, maintainAspectRatio: false, animation: { duration: 1100, easing: 'easeOutQuart' },
          plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => ` ${c.parsed.y} ms` } } },
          scales: { x: { grid: { display: false }, border: { display: false } }, y: { display: false, beginAtZero: true } },
        },
      });
    }
  }

  /* ------------------------------------------------------------------ */
  /* Histórico                                                           */
  /* ------------------------------------------------------------------ */
  async function fetchHistory() {
    const resp = await fetch('/api/history');
    if (!resp.ok) throw new Error('Histórico indisponível');
    state.history = await resp.json();
    return state.history;
  }

  async function loadHistory() {
    const root = $('#history-list');
    try {
      const list = await fetchHistory();
      if (!list.length) {
        root.innerHTML = `<div class="glass p-12 text-center"><div class="empty-icon mx-auto"><i class="fa-solid fa-clock-rotate-left"></i></div>
          <h3 class="text-xl font-bold mt-6">Nenhum scan registrado</h3><p class="text-slate-400 mt-2">Suas análises aparecerão aqui.</p>
          <button class="btn-primary mt-6" data-nav="new"><i class="fa-solid fa-satellite-dish"></i><span>Nova Análise</span></button></div>`;
        return;
      }
      root.innerHTML = list.map((h, i) => `
        <div class="glass hist-item lift" data-open="${esc(h.id)}" style="animation-delay:${Math.min(i, 10) * 50}ms">
          <div class="hist-item-mark" aria-hidden="true"><i class="fa-solid fa-globe"></i></div>
          <div class="min-w-0 flex-1">
            <div class="font-semibold truncate">${esc(h.hostname)}</div>
            <div class="text-xs text-slate-400 font-mono truncate mt-0.5">${esc(h.url)}</div>
            <div class="mt-2 flex flex-wrap gap-2 text-[11.5px]">
              <span class="pill tone-ok">${h.passed} ok</span><span class="pill tone-warn">${h.warnings} alertas</span><span class="pill tone-bad">${h.failed} falhas</span>
              ${h.avgMs !== null && h.avgMs !== undefined ? `<span class="pill tone-blue">${h.avgMs} ms</span>` : ''}
            </div>
          </div>
          <div class="text-right text-xs text-slate-400 hidden sm:block">${esc(fmtDate(h.scannedAt))}</div>
          <div class="flex gap-2">
            <button class="icon-btn" data-rescan="${esc(h.url)}" title="Escanear novamente"><i class="fa-solid fa-rotate"></i></button>
            <button class="icon-btn danger" data-del="${esc(h.id)}" title="Excluir"><i class="fa-solid fa-trash-can"></i></button>
          </div>
        </div>`).join('');
    } catch {
      root.innerHTML = `<div class="glass p-8 text-center text-slate-400">Não foi possível carregar o histórico. Verifique se o servidor está em execução.</div>`;
    }
  }

  async function openHistory(id) {
    try {
      const resp = await fetch(`/api/history/${encodeURIComponent(id)}`);
      if (!resp.ok) throw new Error();
      state.result = await resp.json();
      state.renderedId = null;
      go('results');
    } catch { toast('Não foi possível abrir este scan.', 'bad'); }
  }

  async function deleteHistory(id) {
    try {
      const resp = await fetch(`/api/history/${encodeURIComponent(id)}`, { method: 'DELETE' });
      if (!resp.ok) throw new Error();
      if (state.result && state.result.id === id) { state.result = null; state.renderedId = null; }
      toast('Scan removido.', 'info');
      loadHistory(); refreshRecent();
    } catch { toast('Falha ao remover o scan.', 'bad'); }
  }

  async function refreshRecent() {
    try {
      const list = await fetchHistory();
      const seen = new Set();
      const uniq = list.filter((h) => !seen.has(h.hostname) && seen.add(h.hostname)).slice(0, 4);
      $('#recent-scans').classList.toggle('hidden', !uniq.length);
      $('#recent-list').innerHTML = uniq.map((h) => `<button class="chip" data-rescan="${esc(h.url)}"><i class="fa-solid fa-rotate-right"></i>${esc(h.hostname)}</button>`).join('');
    } catch { $('#recent-scans').classList.add('hidden'); }
  }

  /* ------------------------------------------------------------------ */
  /* Configurações                                                       */
  /* ------------------------------------------------------------------ */
  function syncSettingsUI() {
    const s = state.settings;
    $('#set-timeout').value = Math.round(s.timeout / 1000);
    $('#set-timeout-val').textContent = `${Math.round(s.timeout / 1000)} s`;
    $('#set-samples').value = s.samples;
    $('#set-samples-val').textContent = s.samples;
    $('#set-ua').value = s.userAgent;
    $('#set-expand').checked = !!s.expandAll;
  }

  function bindSettings() {
    syncSettingsUI();
    $('#set-timeout').addEventListener('input', (e) => {
      state.settings.timeout = Number(e.target.value) * 1000;
      $('#set-timeout-val').textContent = `${e.target.value} s`;
      saveSettings();
    });
    $('#set-samples').addEventListener('input', (e) => {
      state.settings.samples = Number(e.target.value);
      $('#set-samples-val').textContent = e.target.value;
      saveSettings();
    });
    $('#set-ua').addEventListener('change', (e) => {
      state.settings.userAgent = e.target.value.trim() || DEFAULTS.userAgent;
      e.target.value = state.settings.userAgent;
      saveSettings(); toast('User-Agent salvo.');
    });
    $('#set-expand').addEventListener('change', (e) => {
      state.settings.expandAll = e.target.checked;
      saveSettings(); state.renderedId = null;
    });
    $('#btn-reset-settings').addEventListener('click', () => {
      state.settings = { ...DEFAULTS };
      saveSettings(); syncSettingsUI(); state.renderedId = null;
      toast('Configurações restauradas.', 'info');
    });
  }

  /* ------------------------------------------------------------------ */
  /* Eventos globais                                                     */
  /* ------------------------------------------------------------------ */
  function applyFilter(f) {
    state.filter = f;
    let visible = 0;
    $$('#checks .check').forEach((c) => {
      const show = f === 'all' || c.dataset.status === f;
      c.classList.toggle('hidden', !show);
      if (show) visible++;
    });
    $$('.tab').forEach((t) => t.classList.toggle('active', t.dataset.filter === f));
    $('#checks-empty').classList.toggle('hidden', visible > 0);
  }

  function exportJson() {
    if (!state.result) return;
    const blob = new Blob([JSON.stringify(state.result, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `secposture-${state.result.target.hostname}-${state.result.scannedAt.slice(0, 10)}.json`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  function rescan(url, requestedTests = null) {
    if (state.scanning) return;
    const tests = Array.isArray(requestedTests) ? requestedTests : getSelectedTests();
    setSelectedTests(tests);
    go('new');
    $('#url-input').value = url;
    startScan(url, tests);
  }

  document.addEventListener('click', (e) => {
    const metric = e.target.closest('[data-metric-detail]');
    if (metric) { openMetricDetail(metric.dataset.metricDetail); return; }

    const modalClose = e.target.closest('[data-metric-modal-close]');
    if (modalClose || e.target.id === 'metric-detail-modal') { closeMetricDetail(); return; }

    const nav = e.target.closest('[data-nav]');
    if (nav) { go(nav.dataset.nav); return; }

    const head = e.target.closest('.check-head');
    if (head) {
      const card = head.closest('.check');
      const details = card && $('.collapse', card);
      const open = !card.classList.contains('open');
      card.classList.toggle('open', open);
      if (details) details.hidden = !open;
      head.setAttribute('aria-expanded', String(open));
      return;
    }
    const copy = e.target.closest('[data-copy]');
    if (copy && state.result) {
      const c = state.result.checks.find((x) => x.id === copy.dataset.copy);
      if (c && c.snippet) copyText(c.snippet);
      return;
    }
    const filter = e.target.closest('[data-filter]');
    if (filter) { applyFilter(filter.dataset.filter); return; }

    const action = e.target.closest('[data-action]');
    if (action) {
      if (action.dataset.action === 'export') exportJson();
      if (action.dataset.action === 'rescan' && state.result) rescan(state.result.target.input, state.result.selectedTests);
      return;
    }
    const re = e.target.closest('[data-rescan]');
    if (re) { e.stopPropagation(); rescan(re.dataset.rescan); return; }
    const del = e.target.closest('[data-del]');
    if (del) { e.stopPropagation(); deleteHistory(del.dataset.del); return; }
    const open = e.target.closest('[data-open]');
    if (open) { openHistory(open.dataset.open); }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && $('#metric-detail-modal')) {
      closeMetricDetail();
      return;
    }
    if (e.key === 'Tab' && $('#metric-detail-modal')) {
      const panel = $('.metric-modal-panel');
      const closeButton = $('[data-metric-modal-close]');
      if (closeButton && (document.activeElement === closeButton || document.activeElement === panel)) {
        e.preventDefault();
        closeButton.focus();
      }
    }
  });

  $('#scan-form').addEventListener('submit', (e) => {
    e.preventDefault();
    startScan($('#url-input').value);
  });

  $('#capabilities-list').addEventListener('change', (e) => {
    if (e.target.matches('.test-checkbox')) updateTestCounter();
  });

  $('#btn-clear-history').addEventListener('click', async () => {
    if (!confirm('Apagar todo o histórico de scans?')) return;
    try {
      const resp = await fetch('/api/history', { method: 'DELETE' });
      if (!resp.ok) throw new Error();
      state.result = null; state.renderedId = null;
      toast('Histórico apagado.', 'info');
      loadHistory(); refreshRecent();
    } catch { toast('Falha ao apagar o histórico.', 'bad'); }
  });

  /* ------------------------------------------------------------------ */
  /* Init                                                                */
  /* ------------------------------------------------------------------ */
  bindSettings();
  updateTestCounter();
  refreshRecent();
})();
