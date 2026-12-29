(() => {
  const token = document.querySelector('meta[name="recon-csrf-token"]')?.content || '';
  const errorMessage = (error, fallback) => error instanceof Error && error.message ? error.message : fallback;
  const requestJSON = async (url, options) => {
    const response = await fetch(url, options);
    let payload;
    try {
      payload = await response.json();
    } catch (_) {
      throw new Error(response.ok ? '서버 응답을 읽지 못했습니다' : `요청 실패 (${response.status})`);
    }
    if (!response.ok) throw new Error(payload?.error?.message || `요청 실패 (${response.status})`);
    return payload;
  };
  const renderCapabilities = async () => {
    const capabilities = document.getElementById('capabilities');
    if (!capabilities) return;
    try {
      const run = await requestJSON(`/api/v2/jobs/${jobID}`);
      capabilities.replaceChildren(...(run.manifest || []).map((item) => {
        const li = document.createElement('li');
        li.textContent = `${item.capability}: ${item.status}${item.warning ? ` — ${item.warning}` : ''}`;
        return li;
      }));
      try {
        const artifact = await requestJSON(`/api/v2/jobs/${jobID}/artifacts/interfaces`);
        const counts = document.getElementById('api-counts');
        const documents = document.getElementById('api-documents');
        const endpoints = document.getElementById('api-endpoints');
        const unresolved = document.getElementById('api-unresolved');
        if (counts) counts.textContent = `엔드포인트 ${(artifact.endpoints || []).length}개, 문서 ${(artifact.documents || []).length}개, 미해결 ${(artifact.unresolved || []).length}개`;
        if (documents) documents.replaceChildren(...(artifact.documents || []).map((item) => {
          const li = document.createElement('li');
          li.textContent = `${item.url} — ${item.format}/${item.parse_status}${item.version ? ` (${item.version})` : ''}`;
          return li;
        }));
        if (endpoints) endpoints.replaceChildren(...(artifact.endpoints || []).map((item) => {
          const li = document.createElement('li');
          li.textContent = `${item.method} ${item.url} — ${item.verification}/${item.confidence}`;
          return li;
        }));
        if (unresolved) unresolved.replaceChildren(...(artifact.unresolved || []).map((item) => {
          const li = document.createElement('li');
          li.textContent = `${item.method || 'UNKNOWN'} ${item.expression} — ${item.resolution} @ ${item.document_url}`;
          return li;
        }));
      } catch (_) {
        // Interface discovery may be not requested or skipped for missing input.
      }
    } catch (_) {
      // A v2 record is published atomically when at least one artifact is available.
    }
  };
  const form = document.getElementById('scan-form');
  if (form) {
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const data = new FormData(form);
      const body = {
        target: data.get('target'), mode: data.get('mode'),
        api_urls: String(data.get('api_urls') || '').split('\n').map((v) => v.trim()).filter(Boolean),
        allow_public: data.has('allow_public'), confirm_active: data.has('confirm_active'),
        confirm_authorized: data.has('confirm_authorized')
      };
      const timeoutSeconds = String(data.get('timeout_seconds') || '').trim();
      if (timeoutSeconds !== '') body.timeout_seconds = Number(timeoutSeconds);
      const message = document.getElementById('form-message');
      try {
        const payload = await requestJSON('/api/v1/jobs', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Recon-CSRF-Token': token}, body: JSON.stringify(body)});
        message.textContent = `작업 생성: ${payload.id}`;
        location.href = `/jobs/${payload.id}`;
      } catch (error) {
        message.textContent = `작업 생성 실패: ${errorMessage(error, '요청 실패')}`;
      }
    });
  }
  const jobID = document.querySelector('meta[name="recon-job-id"]')?.content;
  if (!jobID) return;
  const state = document.getElementById('job-state');
  const events = document.getElementById('events');
  const terminalStates = new Set(['succeeded', 'failed', 'canceled']);
  let pollTimer;
  const stopPolling = () => {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = undefined;
  };
  const renderStatus = async () => {
    try {
      const job = await requestJSON(`/api/v1/jobs/${jobID}`);
      state.textContent = job.state;
      const counts = document.getElementById('api-counts');
      const documents = document.getElementById('api-documents');
      const endpoints = document.getElementById('api-endpoints');
      renderCapabilities();
      if (counts && job.api) {
        counts.textContent = `엔드포인트 ${job.counts?.api_endpoints || 0}개, 문서 ${job.counts?.api_documents || 0}개`;
        documents.replaceChildren(...(job.api.documents || []).map((item) => {
          const li = document.createElement('li');
          li.textContent = `${item.url} — ${item.format}/${item.parse_status}${item.version ? ` (${item.version})` : ''}`;
          return li;
        }));
        endpoints.replaceChildren(...(job.api.endpoints || []).map((item) => {
          const li = document.createElement('li');
          const evidence = (item.evidence || []).map((entry) => `${entry.kind} @ ${entry.document_url} [${entry.locator}]: ${entry.observed_value}`).join(', ');
          li.textContent = `${item.method} ${item.url} — ${item.verification}/${item.confidence}${evidence ? ` — ${evidence}` : ''}`;
          return li;
        }));
      }
      if (terminalStates.has(job.state)) stopPolling();
    } catch (error) {
      state.textContent = `상태 조회 실패: ${errorMessage(error, '요청 실패')}`;
    }
  };
  const startPolling = () => {
    if (pollTimer) return;
    renderStatus();
    pollTimer = setInterval(renderStatus, 2000);
  };
  let source;
  try {
    source = new EventSource(`/api/v1/jobs/${jobID}/events`);
    ['progress', 'state', 'warning', 'gap', 'snapshot', 'reset'].forEach((name) => source.addEventListener(name, (event) => {
      events.textContent += `${name}: ${event.data}\n`; renderStatus();
    }));
    source.onerror = () => { source.close(); startPolling(); };
  } catch (_) { startPolling(); }
  document.getElementById('cancel-job')?.addEventListener('click', async () => {
    try {
      const job = await requestJSON(`/api/v1/jobs/${jobID}/cancel`, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Recon-CSRF-Token': token}, body: '{}'});
      state.textContent = job.state;
      renderStatus();
    } catch (error) {
      state.textContent = `취소 실패: ${errorMessage(error, '요청 실패')}`;
    }
  });
})();
