// Приложение: лента инцидентов, панель деталей и вкладки. stage-23: события
// приходят только с wazuh-агентов ВМ (POST /ingest/wazuh) — генераторы демо-
// данных (форма «Добавить событие», «Тестовое событие», «Мок-сценарии») и
// переключатель режимов симуляция/реально удалены по явной команде
// пользователя: реакции playbook всегда реальные (Wazuh active response).

import React, { useEffect, useMemo, useRef, useState } from 'react';

import { actionRuDescription, actionShortLabel, analysisFromHistory, analysisResults,
         canRunAction, confPct, formatDate, formatPlaybookSteps,
         initiatedByBadge, pendingReasonText,
         PLAYBOOK_ACTIONS, recommendedActionCodes,
         resultExecutionBadge, resultNeedsConfirmation, resultValidationBadge,
         resultsAwaitManualRun, resultsNeedConfirmation, SEVERITY_LABELS,
         STATUS_LABELS, structuredAnalysis, verdictBadge }
  from './lib/helpers.js';
import PipelineStatus from './components/PipelineStatus.jsx';
import SeverityFactors from './components/SeverityFactors.jsx';
import SourceZones from './components/SourceZones.jsx';
import { Severity, Status } from './components/Badges.jsx';
import AnalysesView from './components/AnalysesView.jsx';
import NotificationsView from './components/NotificationsView.jsx';
import AuditView from './components/AuditView.jsx';
import RulesView from './components/RulesView.jsx';
import PlaybooksView from './components/PlaybooksView.jsx';
// stage-23 (реальные реакции через Wazuh active response): вкладка «Реакции (ВМ)»
import ResponsesView from './components/ResponsesView.jsx';
import { request } from './api.js';
import { AssessmentEvidence, SourceAlertEvidence, FailedAnalysis, SourceReportedCause } from './components/AssessmentEvidence.jsx';
import { ActionPlanPreview } from './components/ActionPlanPreview.jsx';
import { VpnAccess } from './components/VpnAccess.jsx';
import { TriageArtifacts, TRIAGE_PROFILE } from './components/TriageArtifacts.jsx';
import { actionPlanRequest, reactionStateLabel, reactionSucceeded, resetOutcomeMessage, vpnPlanHasVerifiedRoute } from './lib/actionPlans.js';
import { ANALYSIS_BLOCK_LABELS, TABS, TAB_META, latestAnalysis } from './constants.js';

// [legacy-cleanup] Сравнение JSON-представлений для no-op setState в поллинге:
// объекты приходят из одного и того же API — порядок ключей стабилен.
function sameJson(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

const PAGE_SIZE = 50;
const JOB_POLL_MS = 2500;
const isActiveJob = job => ['queued', 'running'].includes(job?.state);

/* ==================== Приложение ==================== */

export default function App({ user, onLogout }) {
  const isAdmin = user?.role === 'admin';
  const [loadedPage, setLoadedPage] = useState(null);
  const [pageOffset, setPageOffset] = useState(0);
  const pageRequestRef = useRef(0);
  const [health, setHealth] = useState(null);
  const [selected, setSelected] = useState(null);
  const [analysis, setAnalysis] = useState(null);
  const [loading, setLoading] = useState(true);
  // [5] Отдельные busy-флаги: спиннер показывается только на «своей» кнопке,
  // остальные на время любого запроса просто блокируются (anyBusy).
  const [startingJobFor, setStartingJobFor] = useState(null);
  const [jobUpdates, setJobUpdates] = useState({});
  const [jobPollError, setJobPollError] = useState(null);
  const analysisRequests = useRef(new Set());
  const analysisKeys = useRef(new Map());
  const [refreshing, setRefreshing] = useState(false);
  const [executeBusy, setExecuteBusy] = useState(null);
  const [error, setError] = useState('');
  // [15] Мультиселект-фильтры ленты: пустой массив = показывать все значения
  // группы (семантика «Все» без отдельной кнопки); группы сочетаются через AND.
  const [statusFilter, setStatusFilter] = useState([]);
  const [severityFilter, setSeverityFilter] = useState([]);
  const [search, setSearch] = useState('');
  const [toast, setToast] = useState('');
  const [errorToast, setErrorToast] = useState('');
  const [activeTab, setActiveTab] = useState('incidents');

  const [incidentDetail, setIncidentDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [statusBusy, setStatusBusy] = useState(false);
  const [actionPreview, setActionPreview] = useState(null);
  const actionRequestRef = useRef(false);
  // Диалог итогового Summary при закрытии инцидента (фидбек заказчика
  // 2026-11-18): { draft } — редактируемое резюме, предзаполняется из
  // последнего анализа LLM; null — диалог закрыт
  const [summaryDialog, setSummaryDialog] = useState(null);
  // Защита от гонки при быстрой смене инцидентов: устаревшие ответы detail игнорируются.
  const detailReqRef = useRef(0);
  // [18] Актуальный id выбранного инцидента в ref: поллинг фонового анализа
  // сверяется с ним на каждой итерации и прерывается при смене инцидента
  // (значение из замыкания устарело бы — ref всегда синхронен с selected).
  const selectedIdRef = useRef(null);
  useEffect(() => { selectedIdRef.current = selected?.id ?? null; }, [selected?.id]);
  // [legacy-cleanup] Актуальные замыкания для 10-секундного поллинга: interval
  // создаётся один раз, а load/activeTab из его замыкания устарели бы —
  // автообновление выбранного инцидента никогда не срабатывало (selected в
  // замыкании оставался null навсегда), а лента опрашивалась на чужих вкладках.
  const loadRef = useRef(null);
  const activeTabRef = useRef(activeTab);
  const disposedRef = useRef(false);
  useEffect(() => { activeTabRef.current = activeTab; }, [activeTab]);
  useEffect(() => {
    disposedRef.current = false;
    return () => { disposedRef.current = true; };
  }, []);
  // [legacy-cleanup] Таймеры тостов: новый тост сбрасывает таймер предыдущего
  // (иначе короткая серия тостов гасилась первым setTimeout'ом).
  const toastTimerRef = useRef(null);
  const errorToastTimerRef = useRef(null);

  const loadedJob = incidentDetail?.id === selected?.id ? incidentDetail?.analysis_job : null;
  const analysisJob = jobUpdates[selected?.id] || loadedJob;
  const analyzing = (selected?.id != null && startingJobFor === selected.id) || isActiveJob(analysisJob);
  const anyBusy = analyzing;

  const pageQuery = new URLSearchParams({ limit: PAGE_SIZE, offset: pageOffset });
  if (statusFilter.length) pageQuery.set('status', statusFilter.join(','));
  if (severityFilter.length) pageQuery.set('severity', severityFilter.join(','));
  if (search.trim()) pageQuery.set('search', search.trim());
  const pagePath = '/incidents/page?' + pageQuery;
  const currentPagePathRef = useRef(pagePath);
  currentPagePathRef.current = pagePath;
  const currentPage = loadedPage?.path === pagePath ? loadedPage.data : null;
  const incidents = currentPage?.items || [];
  const pageTotal = currentPage?.total ?? 0;
  const pageFirst = incidents.length ? pageOffset + 1 : 0;
  const pageLast = pageOffset + incidents.length;
  const pageLoading = loading || (!currentPage && !error);
  const stats = loadedPage?.data?.summary;

  function showToast(message) {
    setToast(message);
    clearTimeout(toastTimerRef.current);
    toastTimerRef.current = setTimeout(() => setToast(''), 3500);
  }

  function showErrorToast(message) {
    setErrorToast(message);
    clearTimeout(errorToastTimerRef.current);
    errorToastTimerRef.current = setTimeout(() => setErrorToast(''), 4500);
  }

  // [15] Клик по чипу мультиселект-фильтра: toggle значения; можно выбрано
  // несколько в каждой группе, пустой набор = показывать все значения группы.
  function toggleFilterValue(setter, value) {
    setPageOffset(0);
    setter(prev => (prev.includes(value) ? prev.filter(v => v !== value) : [...prev, value]));
  }

  async function loadIncidentDetail(id, completedJob = null) {
    // [5г] спиннер загрузки detail в карточке инцидента
    const reqId = ++detailReqRef.current;
    setDetailLoading(true);
    try {
      const detail = await request(`/incidents/${id}`);
      if (reqId !== detailReqRef.current || selectedIdRef.current !== id || disposedRef.current) return;
      setIncidentDetail(detail);
      setSelected(prev => prev?.id === id && detail.status && prev.status !== detail.status
        ? { ...prev, status: detail.status }
        : prev);
      // [2] Восстановление последней рекомендации: если свежего анализа нет,
      // панель результата собирается из последнего анализа истории.
      const latest = detail?.analyses?.find(item => item.id === detail.analysis_version) ||
        latestAnalysis(detail?.analyses);
      const last = completedJob
        ? detail?.analyses?.find(item => item.id === completedJob.analysis_id)
        : latest;
      const next = last ? { ...analysisFromHistory(last), version: last.id } : null;
      setAnalysis(prev => last && (completedJob ||
        (prev?.version === next?.version && prev?.fromHistory === false))
        ? { ...next, fromHistory: false }
        : next);
      if (completedJob && !last) {
        showErrorToast('Задание завершено, но его результат пока недоступен. Обновите карточку.');
      }
    } catch (e) {
      if (reqId === detailReqRef.current) setError(e.message);
    } finally {
      if (reqId === detailReqRef.current) setDetailLoading(false);
    }
  }

  useEffect(() => {
    setIncidentDetail(null);
    setActionPreview(null);
    // [2] при смене инцидента результат предыдущего сбрасывается, затем панель
    // восстанавливается из истории нового инцидента (в loadIncidentDetail)
    setAnalysis(null);
    if (selected?.id) loadIncidentDetail(selected.id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected?.id]);

  async function load() {
    const reqId = ++pageRequestRef.current;
    const isCurrent = () => reqId === pageRequestRef.current &&
      currentPagePathRef.current === pagePath && !disposedRef.current;
    try {
      const [pageResult, healthResult] = await Promise.allSettled([
        request(pagePath), request('/health'),
      ]);
      if (!isCurrent()) return;
      if (healthResult.status === 'fulfilled') {
        setHealth(prev => sameJson(prev, healthResult.value) ? prev : healthResult.value);
      }
      if (pageResult.status === 'rejected') throw pageResult.reason;
      const data = pageResult.value;
      if (pageOffset > 0 && pageOffset >= data.total) {
        const lastOffset = Math.floor(Math.max(0, data.total - 1) / PAGE_SIZE) * PAGE_SIZE;
        setPageOffset(lastOffset);
        return;
      }
      setError('');
      setLoadedPage(prev => prev?.path === pagePath && sameJson(prev.data, data)
        ? prev : { path: pagePath, data });
      // Навигация по страницам/фильтрам не меняет выбранный инцидент.
      setSelected(prev => {
        const fresh = prev && data.items.find(item => item.id === prev.id);
        return fresh && !sameJson(prev, fresh) ? fresh : prev;
      });
    } catch (e) {
      if (isCurrent()) setError(e.message);
    } finally {
      if (isCurrent()) setLoading(false);
    }
  }

  useEffect(() => { loadRef.current = load; });

  useEffect(() => {
    setLoading(true);
    loadRef.current();
  }, [pagePath]);

  useEffect(() => {
    const onVisible = () => {
      if (document.visibilityState === 'visible' && activeTabRef.current === 'incidents') loadRef.current();
    };
    const timer = setInterval(onVisible, 10000);
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, []);

  // [5в] Ручное обновление — спиннер на кнопке «Обновить».
  // Автообновление раз в 10с идёт через load() без индикатора, чтобы кнопка не мигала.
  async function refreshAll() {
    if (refreshing) return;
    setRefreshing(true);
    const incidentId = selected?.id;
    try {
      await load();
      if (incidentId && selectedIdRef.current === incidentId) await loadIncidentDetail(incidentId);
    } finally {
      setRefreshing(false);
    }
  }

  const filtersActive = statusFilter.length > 0 || severityFilter.length > 0 || search.trim() !== '';

  const lastDetailAnalysis = useMemo(() => latestAnalysis(incidentDetail?.analyses), [incidentDetail]);

  // [15] Инцидент закреплён за другим аналитиком: кнопки статуса неактивны
  // (бэкенд всё равно вернул бы 403 — stage-14), подсказка объясняет, кто владелец.
  const foreignOwner = !isAdmin &&
    !!incidentDetail?.analyst?.username &&
    incidentDetail.analyst.username !== user?.username;

  // [16] Инцидент закрыт: запрещены все манипуляции, кроме возврата в работу —
  // смена статуса, повторный анализ, запуск и подтверждение действий.
  const incidentClosed = selected?.status === 'closed';

  const detailMatchesSelection = incidentDetail?.id === selected?.id;
  const analysisVersion = detailMatchesSelection ? incidentDetail?.analysis_version : null;
  const actionPlans = Number.isInteger(analysisVersion)
    ? (incidentDetail.action_plans || []).filter(plan => plan.analysis_version === analysisVersion)
    : [];
  const previewPlan = actionPreview?.incidentId === selected?.id
    ? actionPlans.find(plan => plan.id === actionPreview.planId)
    : null;
  const actionBlocked = incidentClosed || foreignOwner || anyBusy || statusBusy || detailLoading ||
    !!executeBusy || !Number.isInteger(analysisVersion);
  const pendingConfirmation = actionPlans.some(plan => plan.requires_confirmation) ||
    (analysis?.version === analysisVersion && resultsNeedConfirmation(
      analysisResults(analysis).filter(r => !incidentDetail?.manual_actions?.[r.action])
    ));

  // [17] Ручной режим (medium/high/critical): есть действия, ожидающие запуска
  // оператором — конвейер показывает Playbook как активный этап
  const awaitingManualRun = resultsAwaitManualRun(analysisResults(analysis));

  // [18] Структурированные поля вердикта LLM: у свежего анализа — в recommendation,
  // у панели из истории — в response_raw.recommendation (см. structuredAnalysis).
  const structured = useMemo(() => structuredAnalysis(analysis), [analysis]);
  const assessment = analysis?.response_raw?.assessment;
  const verifiedEvidence = ['ollama_evidence_v1', 'zai_evidence_v1', 'zai_evidence_v2'].includes(assessment?.source);
  const evidenceAssessment = verifiedEvidence || assessment?.source === 'unverified_provider_v1';
  const reviewDecision = analysis?.response_raw?.auto_decision;
  const needsIndependentReview = !incidentClosed &&
    reviewDecision?.state === 'kept_open' &&
    reviewDecision?.reason === 'independent_authorization_missing';


  // [18] Результаты анализа по каждому действию — для бокса «Предложенные действия»
  const resultItems = analysisResults(analysis);

  // [18] Отметки «действие запускали вручную» — теперь СЕРВЕРНЫЕ: приходят в
  // Incident.manual_actions (GET /incidents/{id}) как
  // { [action]: { mode, at, by } } и видны всем операторам, а не только
  // в localStorage того, кто запускал.
  const manualRuns = incidentDetail?.manual_actions || {};
  const triageMark = manualRuns.collect_evidence;
  const vpnMark = manualRuns.terminate_vpn;
  const vpnRestored = vpnMark?.state === 'vpn_access_restored';
  const showVpnAccess = isAdmin && detailMatchesSelection && !!vpnMark?.vpn_revocation &&
    Number.isInteger(vpnMark.attempt_id) && !vpnRestored && vpnMark.state !== 'not_started';
  const currentTriage = incidentDetail?.id === selected?.id &&
    Number.isInteger(analysisVersion) && triageMark?.triage_profile === TRIAGE_PROFILE &&
    Number.isInteger(triageMark.attempt_id) && triageMark.attempt_id > 0;
  const collectPlan = actionPlans.some(plan => plan.action === 'collect_evidence');

  const tabMeta = TAB_META[activeTab] || TAB_META.incidents;
  // [6] бейдж источника для свежего результата анализа
  const freshBadge = initiatedByBadge(analysis);
  // [2] панель, восстановленная из истории, не блокирует повторный запуск анализа
  const hasFreshAnalysis = !!analysis && !analysis.fromHistory;
  // [18] Статус «анализ выполнен» — серверный: инцидент с непустой историей
  // анализов считается проанализированным. Переживает смену таски и
  // перезагрузку, виден другим операторам; повторный запуск — ссылкой рядом.
  const analysisDone = hasFreshAnalysis || (incidentDetail?.analyses || []).length > 0;

  // Работаем только с возвращённым ID задания, а не с датой любого нового анализа.
  async function runAnalysis() {
    if (!selected || analyzing || incidentClosed || foreignOwner) return;
    const incidentId = selected.id;
    if (analysisRequests.current.has(incidentId)) return;
    analysisRequests.current.add(incidentId);
    setStartingJobFor(incidentId);
    setJobPollError(null);
    setError('');
    setActionPreview(null);
    try {
      const key = analysisKeys.current.get(incidentId) ||
        (globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random()}`);
      analysisKeys.current.set(incidentId, key);
      const result = await request(`/incidents/${incidentId}/analyze`, {
        method: 'POST', headers: { 'Idempotency-Key': key },
      });
      const jobId = result?.job_id ?? result?.analysis?.job_id;
      if (jobId == null) throw new Error('Сервер не вернул номер задания анализа');
      const job = result.job ?? {
        id: jobId, incident_id: incidentId, state: result.analysis?.state || 'queued',
      };
      if (job.id !== jobId || job.incident_id !== incidentId) {
        throw new Error('Сервер вернул другое задание анализа');
      }
      analysisKeys.current.delete(incidentId);
      if (!disposedRef.current) setJobUpdates(prev => ({ ...prev, [incidentId]: job }));
      if (job.state === 'completed' && selectedIdRef.current === incidentId && !disposedRef.current) {
        await loadIncidentDetail(incidentId, job);
      }
    } catch (e) {
      if (selectedIdRef.current === incidentId && !disposedRef.current) showErrorToast(e.message);
    } finally {
      analysisRequests.current.delete(incidentId);
      if (!disposedRef.current) setStartingJobFor(prev => prev === incidentId ? null : prev);
    }
  }

  const activeJobId = isActiveJob(analysisJob) ? analysisJob.id : null;
  const jobIncidentId = selected?.id;
  useEffect(() => {
    if (activeJobId == null || jobIncidentId == null) return;
    const controller = new AbortController();
    let nextPoll;
    const stillCurrent = () => !controller.signal.aborted && selectedIdRef.current === jobIncidentId;
    async function poll() {
      try {
        const job = await request(`/incidents/${jobIncidentId}/analysis-jobs/${activeJobId}`, {
          signal: controller.signal,
        });
        if (!stillCurrent()) return;
        if (job?.id !== activeJobId || job?.incident_id !== jobIncidentId ||
            !['queued', 'running', 'completed', 'failed'].includes(job.state)) {
          throw new Error('Сервер вернул состояние другого задания или неизвестный статус');
        }
        setJobPollError(null);
        setJobUpdates(prev => ({ ...prev, [jobIncidentId]: job }));
        if (job.state === 'completed') {
          await loadIncidentDetail(jobIncidentId, job);
          if (stillCurrent()) loadRef.current();
          return;
        }
        if (job.state === 'failed') return;
      } catch (e) {
        if (!stillCurrent()) return;
        setJobPollError({ incidentId: jobIncidentId, message: e.message });
      }
      if (stillCurrent()) nextPoll = setTimeout(poll, JOB_POLL_MS);
    }
    poll();
    return () => {
      controller.abort();
      clearTimeout(nextPoll);
    };
    // Замыкание зависит только от пары инцидент–задание, не от фазы queued/running.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeJobId, jobIncidentId]);

  async function changeStatus(status) {
    if (!selected || status === selected.status) return;
    // Закрытие — через диалог итогового Summary (фидбек заказчика 2026-11-18):
    // резюме предзаполняется из последнего анализа LLM и редактируется
    if (status === 'closed') {
      setSummaryDialog({ draft: incidentDetail?.analyses?.[0]?.description || '' });
      return;
    }
    await submitStatus(status, null);
  }

  async function submitStatus(status, summary) {
    if (!selected || status === selected.status) return;
    setStatusBusy(true);
    try {
      const body = { status };
      if (summary !== null && summary !== undefined) body.summary = summary;
      const updated = await request(`/incidents/${selected.id}/status`, {
        method: 'PATCH',
        body: JSON.stringify(body),
      });
      setSelected(prev => (prev && prev.id === updated?.id ? { ...prev, ...updated } : prev));
      await loadIncidentDetail(selected.id);
      await load();
      setSummaryDialog(null);
      showToast(`Статус инцидента #${selected.id}: ${STATUS_LABELS[status] || status}`);
    } catch (e) { setError(e.message); }
    finally { setStatusBusy(false); }
  }

  async function prepareAction(action) {
    if (!selected || !PLAYBOOK_ACTIONS.includes(action) || actionBlocked || actionRequestRef.current) return;
    const incidentId = selected.id;
    const existing = actionPlans.find(plan => plan.action === action &&
      (action !== 'terminate_vpn' || vpnPlanHasVerifiedRoute(plan)));
    if (existing) {
      setActionPreview({ incidentId, planId: existing.id });
      return;
    }
    actionRequestRef.current = true;
    setExecuteBusy(action);
    setActionPreview(null);
    try {
      const result = await request(`/incidents/${incidentId}/prepare-action`, {
        method: 'POST',
        body: JSON.stringify({ action, analysis_version: analysisVersion }),
      });
      if (selectedIdRef.current !== incidentId) return;
      if (!result?.plan) {
        showErrorToast(result?.execution?.result || result?.validation?.reason || 'Маршрут не подготовлен');
        return;
      }
      // Открываем маршрут только по сохранённому ID из свежей карточки, а не
      // подставляем цель/адресата из рекомендации или из состояния формы.
      await loadIncidentDetail(incidentId);
      if (selectedIdRef.current === incidentId) {
        setActionPreview({ incidentId, planId: result.plan.id });
      }
    } catch (e) {
      if (selectedIdRef.current === incidentId) {
        showErrorToast(e.message);
        await loadIncidentDetail(incidentId);
      }
    } finally {
      actionRequestRef.current = false;
      setExecuteBusy(null);
    }
  }

  async function dispatchAction() {
    if (!previewPlan || actionBlocked || actionRequestRef.current ||
        selectedIdRef.current !== actionPreview?.incidentId) return;
    const submission = actionPlanRequest(previewPlan, analysisVersion, isAdmin);
    if (!submission) return;
    const incidentId = actionPreview.incidentId;
    actionRequestRef.current = true;
    setExecuteBusy(previewPlan.action);
    try {
      const result = await request(`/incidents/${incidentId}/${submission.path}`, {
        method: 'POST',
        body: JSON.stringify(submission.body),
      });
      if (selectedIdRef.current !== incidentId) return;
      const state = result?.execution?.state;
      const message = previewPlan.action === 'collect_evidence' && state === 'manager_accepted'
        ? 'Команда принята менеджером. Ожидание отчёта.'
        : reactionStateLabel(state);
      if (reactionSucceeded(previewPlan.action, state)) {
        showToast(message);
      } else {
        const detail = result?.execution?.result;
        showErrorToast(detail ? `${message}: ${detail}` : message);
      }
    } catch (e) {
      if (selectedIdRef.current === incidentId) showErrorToast(e.message);
    } finally {
      if (selectedIdRef.current === incidentId) {
        setActionPreview(null);
        await loadIncidentDetail(incidentId);
      }
      actionRequestRef.current = false;
      setExecuteBusy(null);
    }
  }

  async function refreshVpnAttempt(incidentId, updated) {
    if (selectedIdRef.current !== incidentId) return;
    if (updated.state === 'vpn_access_restored') showToast(reactionStateLabel(updated.state));
    await loadIncidentDetail(incidentId);
  }

  async function resetActionMarks() {
    if (!selected || actionBlocked || actionRequestRef.current) return;
    const incidentId = selected.id;
    actionRequestRef.current = true;
    setExecuteBusy('reset');
    try {
      const data = await request(`/incidents/${incidentId}/reset-actions`, { method: 'POST' });
      if (selectedIdRef.current !== incidentId) return;
      await loadIncidentDetail(incidentId);
      const undo = Array.isArray(data?.undo) ? data.undo : [];
      const message = resetOutcomeMessage(undo);
      if (undo.some(row => ['delivery_unknown', 'dispatching', 'not_started'].includes(row.state))) {
        showErrorToast(message);
      } else {
        showToast(message);
      }
    } catch (e) {
      if (selectedIdRef.current === incidentId) showErrorToast(e.message);
    } finally {
      actionRequestRef.current = false;
      setExecuteBusy(null);
    }
  }

  async function openIncidentFromTab(incidentId) {
    if (incidentId === null || incidentId === undefined) return;
    setActiveTab('incidents');
    try {
      const known = incidents.find(x => x.id === incidentId);
      const incident = known || await request(`/incidents/${incidentId}`);
      // [2] повторное открытие того же инцидента панель результата не сбрасывает
      const sameId = selected?.id === incident.id;
      setSelected(incident);
      if (!sameId) setAnalysis(null);
    } catch (e) { setError(e.message); }
  }

  const handleSelectIncident = (incident) => {
    selectedIdRef.current = incident.id;
    // [2] клик по уже выбранному инциденту не сбрасывает панель результата
    const sameId = selected?.id === incident.id;
    setSelected(incident);
    if (!sameId) setAnalysis(null);
  };

  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark">S</div><div><strong>SIEM Intelligence</strong><small>LLM Incident Center</small></div></div>
      <nav>
        {TABS.map(tab => (
          <button
            key={tab.id}
            className={`nav-item ${activeTab === tab.id ? 'active' : ''}`}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.icon} <span>{tab.label}</span>
          </button>
        ))}
        <button className="nav-item" onClick={() => window.open('/docs', '_blank')}>⌘ <span>API / Swagger</span></button>
      </nav>
      <div className="user-box">
        <div className="user-meta">
          <div className="user-name">{user?.username || '—'}</div>
          <span className={`badge-role ${isAdmin ? 'admin' : ''}`}>
            {isAdmin ? 'администратор' : 'аналитик'}
          </span>
        </div>
        <button className="btn-logout" onClick={onLogout}>Выйти</button>
      </div>
    </aside>
    <main className="main">
      <header className="topbar">
        <div><div className="eyebrow">{tabMeta.eyebrow}</div><h1>{tabMeta.title}</h1></div>
        <div className="top-actions">
          <div className={`system-status ${health?.status === 'ok' ? 'online' : ''}`}><i></i>{health?.status === 'ok' ? 'Система работает' : 'Проверка...'}</div>
          <button className="ghost" onClick={refreshAll} disabled={refreshing}>
            {refreshing ? <><span className="spinner spinner-dark"></span> Обновление...</> : '↻ Обновить'}
          </button>
        </div>
      </header>
      {error && <div className="alert error">⚠ {error}</div>}
      {toast && <div className="toast">✓ {toast}</div>}
      {errorToast && <div className="toast toast-error">⚠ {errorToast}</div>}

      {activeTab === 'incidents' ? <>
        <section className="stats">
          <div className="stat"><span>Всего инцидентов</span><b>{stats?.total ?? '—'}</b><em>за всё время</em></div>
          <div className="stat critical"><span>Критические</span><b>{stats?.critical ?? '—'}</b><em>требуют внимания</em></div>
          <div className="stat high"><span>Высокий риск</span><b>{stats?.high ?? '—'}</b><em>приоритетный анализ</em></div>
          <div className="stat"><span>Активные</span><b>{stats?.active ?? '—'}</b><em>не закрыты</em></div>
        </section>
        <section className="workspace">
          <div className="panel incidents-panel">
            <div className="panel-head">
              <div><h2>Лента инцидентов</h2><p>События с wazuh-агентов ВМ, нормализованные и объединённые корреляцией</p></div>
            </div>
            {/* [15] Мультиселект-фильтры: клик по чипу — toggle, можно несколько в группе;
                пустой выбор группы = показывать все значения (семантика «Все» без кнопки) */}
            <div className="filters"><div className="search">⌕<input placeholder="Поиск по инцидентам..." value={search} onChange={e => { setPageOffset(0); setSearch(e.target.value); }} /></div><div className="filter-group"><span className="filter-group-label">Статус</span><div className="filter-tabs">{Object.entries(STATUS_LABELS).map(([value, label]) => <button key={value} className={statusFilter.includes(value) ? 'selected' : ''} onClick={() => toggleFilterValue(setStatusFilter, value)}>{label}</button>)}</div></div><div className="filter-group"><span className="filter-group-label">Критичность</span><div className="filter-tabs">{Object.entries(SEVERITY_LABELS).map(([value, label]) => <button key={value} className={severityFilter.includes(value) ? 'selected' : ''} onClick={() => toggleFilterValue(setSeverityFilter, value)}>{label}</button>)}</div></div>
              {/* [16] Счётчик и сброс — делают мультиселект-фильтры заметнее */}
              {currentPage && <span className="filter-count">Показано: {pageFirst}–{pageLast} из {pageTotal}</span>}
              {filtersActive && (
                <button className="filter-reset" title="Сбросить статус, критичность и поиск" onClick={() => { setPageOffset(0); setStatusFilter([]); setSeverityFilter([]); setSearch(''); }}>✕ Сбросить</button>
              )}
            </div>
            {pageLoading ? <div className="empty">Загрузка данных...</div> : !currentPage ? null : incidents.length === 0 ? <div className="empty"><div className="empty-icon">✓</div><h3>{filtersActive ? 'По фильтрам ничего не найдено' : 'Инцидентов пока нет'}</h3><p>Инциденты создаются при срабатывании правил корреляции на событиях с wazuh-агентов ВМ — выполните сценарий из docs/E2E_SCENARIOS.md.</p></div> : <div className="incident-list">{incidents.map(i => <button className={`incident-row ${selected?.id === i.id ? 'selected-row' : ''}`} key={i.id} onClick={() => handleSelectIncident(i)}><div className={`risk-dot ${i.severity}`}></div><div className="incident-main"><div className="incident-title"><strong>#{i.id} · {i.title}</strong><Severity value={i.severity}/></div><p>{i.description || 'Описание отсутствует'}{i.attack_type ? ` · ${i.attack_type}` : ''}</p><span>Риск: {i.risk_score}{i.asset?.criticality ? ` · ${i.asset.criticality}` : ''} · {formatDate(i.created_at)}</span></div><Status value={i.status}/><span className="chevron">›</span></button>)}</div>}
            {currentPage && (pageTotal > PAGE_SIZE || pageOffset > 0) && (
              <nav className="filter-tabs" aria-label="Страницы ленты инцидентов">
                <button type="button" disabled={pageLoading || pageOffset === 0}
                  onClick={() => setPageOffset(offset => Math.max(0, offset - PAGE_SIZE))}>Назад</button>
                <span>Страница {Math.floor(pageOffset / PAGE_SIZE) + 1}</span>
                <button type="button" disabled={pageLoading || pageOffset + PAGE_SIZE >= pageTotal}
                  onClick={() => setPageOffset(offset => offset + PAGE_SIZE)}>Далее</button>
              </nav>
            )}
          </div>
          <div className="panel detail-panel">
            {!selected ? <div className="detail-empty"><div className="radar">◉</div><h2>Выберите инцидент</h2><p>Здесь появятся контекст события, результат оценки риска и справочный разбор модели.</p></div> : <>
              <div className="detail-head"><div><span className="muted">ИНЦИДЕНТ #{selected.id}</span><h2>{selected.title}</h2></div><Severity value={selected.severity}/></div>

              {/* [7] Краткая памятка по роли аналитика — сворачиваемая */}
              <details className="role-hint">
                <summary>Роль аналитика — как работать с инцидентом</summary>
                <ol>
                  <li>Запустите интеллектуальный анализ (кнопка ниже) — анализ выполняется в фоне, результат появится в панели сам. Действия анализ только рекомендует — их запускает оператор.</li>
                  <li>При критическом активе аналитик подготавливает маршрут; только администратор может проверить его и отправить команду.</li>
                  <li>Приём команды менеджером Wazuh не подтверждает, что агент её исполнил.</li>
                  <li>Меняйте статус инцидента кнопками блока «Изменить статус».</li>
                </ol>
              </details>

              <div className="detail-grid"><div><label>Статус</label><Status value={selected.status}/></div><div><label>Создан</label><span>{formatDate(selected.created_at)}</span></div><div><label>Уровень риска</label><span>{selected.risk_score} / 100</span></div><div><label>Тип атаки</label><span>{selected.attack_type || '-'}</span></div><div><label>Актив</label><span>{selected.asset?.name || '-'}</span></div><div><label>Критичность актива</label><span>{selected.asset?.criticality || '-'}</span></div><div><label>Назначен</label><span className="assignee-cell">{incidentDetail?.analyst?.username ? (<><span className="assignee-badge" title={incidentDetail.analyst.role ? `Роль: ${incidentDetail.analyst.role}` : 'Закреплённый аналитик'}>{incidentDetail.analyst.username}</span>{incidentDetail.analyst.username === user?.username && <span className="assignee-badge mine" title="Инцидент закреплён за вами">твой</span>}</>) : <span className="assignee-badge none" title="Инцидент ещё не закреплён — закрепляется при первом анализе или смене статуса">не закреплён</span>}</span></div></div>

              {/* [22] Блок «Оценка критичности»: из каких факторов получился уровень
                  критичности — база по матрице MITRE + повышения и числовая модель
                  риска §3.3.3, с числами и объяснениями (Incident.severity_factors) */}
              <SeverityFactors factors={incidentDetail?.severity_factors} />

              {/* Правка заказчика №3: «Источники активности» — принадлежность
                  каждого src_ip по справочнику подсетей (network_zones):
                  внутрикорпоративная (скрапер и т.п.) или внешняя; аналитик видит
                  источник атаки без разбора сырых событий */}
              <SourceZones zones={incidentDetail?.source_zones} />

              <div className="status-controls">
                <label>Изменить статус</label>
                <div className="status-buttons">
                  {['new', 'in_progress', 'closed'].map(s => (
                    <button
                      key={s}
                      className={`status-btn ${selected.status === s ? 'current' : ''}`}
                      onClick={() => changeStatus(s)}
                      // [16] из closed доступен только возврат в работу
                      disabled={statusBusy || selected.status === s || foreignOwner || (incidentClosed && s !== 'in_progress')}
                    >
                      {STATUS_LABELS[s]}
                    </button>
                  ))}
                </div>
                {foreignOwner && (
                  <small className="status-hint">
                    Инцидент закреплён за {incidentDetail.analyst.username} — статус
                    может менять владелец или администратор.
                  </small>
                )}
                {incidentClosed && (
                  <small className="status-hint">
                    Инцидент закрыт — доступен возврат в работу.
                  </small>
                )}
              </div>

              <div className="section"><label>Описание</label><div className="description">{selected.description || 'Описание отсутствует.'}</div></div>

              {detailLoading && <div className="detail-loading"><span className="spinner spinner-dark"></span> Загрузка событий и истории анализов...</div>}

              <PipelineStatus
                analysis={analysis}
                analysesLength={(incidentDetail?.analyses || []).length}
                pendingConfirmation={pendingConfirmation}
                awaitingManualRun={awaitingManualRun}
              />

              {pendingConfirmation && (
                <div className="pending-banner">
                  <div>
                    <strong>Требуется подтверждение администратора</strong>
                    <span>
                      {pendingReasonText(analysis, lastDetailAnalysis) ||
                       'Рекомендованное действие превышает уровень автономности и ожидает вашего одобрения.'}
                    </span>
                  </div>
                  <span className="pending-waiting">
                    Подготовьте или откройте маршрут нужного действия.
                  </span>
                </div>
              )}

              {/* [2]/[18] Статус кнопки анализа — СЕРВЕРНЫЙ (история анализов инцидента):
                  «✓ Анализ выполнен» не сбрасывается при смене таски и перезагрузке и
                  виден другим операторам; повторный запуск — ссылкой «↻ Повторить анализ»
                  (LLM недетерминирована, повторный анализ — нормальное действие оператора);
                  [16] на закрытом инциденте анализ недоступен до возврата в работу */}
              <div className="analyze-row">
                <button className="analyze" onClick={runAnalysis} disabled={anyBusy || analysisDone || incidentClosed || foreignOwner || detailLoading}>
                  {analyzing ? <><span className="spinner"></span> {
                    analysisJob?.state === 'queued' ? 'Анализ в очереди' :
                    analysisJob?.state === 'running' ? 'Выполняется анализ...' : 'Планируется анализ...'
                  }</> :
                   incidentClosed ? 'Инцидент закрыт — верните в работу' :
                   analysisDone ? (analysisJob?.state === 'failed' ? 'Есть предыдущий анализ' : '✓ Анализ выполнен') :
                   '✦ Запустить интеллектуальный анализ'}
                </button>
                {analysisDone && !analyzing && !incidentClosed && (
                  <button
                    className="link-btn analyze-rerun"
                    onClick={runAnalysis}
                    disabled={anyBusy || foreignOwner || detailLoading}
                    title="Запустить повторный LLM-анализ — модель недетерминирована, результат может отличаться"
                  >
                    ↻ Повторить анализ
                  </button>
                )}
              </div>

              {analysisJob?.state === 'failed' && (
                <FailedAnalysis error={analysisJob.error} hasHistory={!!analysis} />
              )}
              {jobPollError?.incidentId === selected?.id && analyzing && (
                <small role="status">Не удалось проверить задание. Повторяем запрос статуса.</small>
              )}

              {(!verifiedEvidence || analysisJob?.state === 'failed') &&
                incidentDetail?.source_reported_cause && (
                  <SourceReportedCause cause={incidentDetail.source_reported_cause} />
                )}

              {analysis && (
                <div className={`analysis-result${analyzing ? ' busy-dim' : ''}`}>
                  <div className="result-head">
                    <h3>{analysisJob?.state === 'failed' ? 'Предыдущий анализ' : 'Результат анализа'}</h3>
                    <span className="result-head-right">
                      {freshBadge && (
                        <span className={`initiated-badge ${freshBadge.cls}`} title={freshBadge.title}>{freshBadge.text}</span>
                      )}
                      {/* [2] отдельный признак «откуда показаны данные» — не путать с авто/вручную */}
                      {analysis?.fromHistory && (
                        <span className="initiated-badge history" title="Показан результат последнего анализа; запусти анализ заново для свежего">из истории</span>
                      )}
                    </span>
                  </div>
                  <SourceAlertEvidence evidence={
                    analysis?.response_raw?.recommendation?.source_alert_evidence ||
                    analysis?.recommendation?.source_alert_evidence
                  } />
                  {evidenceAssessment ? (
                    <>
                    {/* Консультативный вердикт модели — тем же бейджем, что и в обычном анализе */}
                    {structured.verdict && (
                      <div className="verdict-row">
                        <span
                          className={`badge ${verdictBadge(structured.verdict).cls}`}
                          title={verdictBadge(structured.verdict).title}
                        >
                          {verdictBadge(structured.verdict).text}
                        </span>
                      </div>
                    )}
                    <AssessmentEvidence assessment={assessment} decision={reviewDecision?.detail} showSource={analysisJob?.state !== 'failed'} />
                    </>
                  ) : (<>
                  {/* [18] Строка вердикта LLM; у старых анализов вердикта нет — бейдж не показываем */}
                  <div className="verdict-row">
                    {structured.verdict && (
                      <span
                        className={`badge ${verdictBadge(structured.verdict).cls}`}
                        title={verdictBadge(structured.verdict).title}
                      >
                        {verdictBadge(structured.verdict).text}
                      </span>
                    )}
                    {analysis.recommendation?.confidence != null && (<span className="verdict-confidence">Уверенность: <b>{confPct(analysis.recommendation?.confidence)}</b></span>)}
                  </div>
                  {needsIndependentReview && (
                    <div className="result-notice" role="status">
                      {reviewDecision.detail || 'Требуется проверка оператора. Независимого подтверждения нет; инцидент оставлен открытым.'}
                    </div>
                  )}
                  <div className="recommendation">
                    <div>
                      <label>Рекомендованное действие</label>
                      <strong>
                        {analysis.recommendation?.action ||
                         analysis.recommendation?.recommended_action ||
                         '—'}
                      </strong>
                    </div>
                  </div>
                  {/* [18] Резюме анализа; у старых анализов summary нет — прежний текст обоснования */}
                  {structured.summary ? (
                    <div className="analysis-block">
                      <label>Резюме</label>
                      <p>{structured.summary}</p>
                    </div>
                  ) : (
                    <p>
                      {analysis.recommendation?.reason ||
                       analysis.recommendation?.explanation ||
                       'Модель не вернула текстовое обоснование.'}
                    </p>
                  )}
                  {/* [18] Структурированные блоки анализа — рендерим только непустые списки */}
                  {ANALYSIS_BLOCK_LABELS.filter(([field]) => structured[field].length > 0).map(([field, label]) => (
                    <div className="analysis-block" key={field}>
                      <label>{label}</label>
                      <ul>
                        {structured[field].map((line, i) => <li key={i}>{line}</li>)}
                      </ul>
                    </div>
                  ))}
                  {structured.process_tree.length > 0 && (
                    <div className="analysis-block">
                      <label>Дерево процессов</label>
                      <pre className="process-tree">{structured.process_tree.join('\n')}</pre>
                    </div>
                  )}
                  {/* Сырой ответ модели (response_raw) — как вернул провайдер, без
                      нормализации и подписей: полный JSON (Ollama / OpenAI-совместимый,
                      включая reasoning-поля). Схлопнуто по умолчанию — раскрывается
                      для проверки «что модель вернула на самом деле» */}
                  {(() => {
                    const raw = analysis.response_raw;
                    const rawText = typeof raw === 'string' ? raw : (raw ? JSON.stringify(raw, null, 2) : '');
                    return rawText ? (
                      <details className="analysis-block raw-response">
                        <summary>Сырой ответ модели (JSON)</summary>
                        <pre className="process-tree">{rawText}</pre>
                      </details>
                    ) : null;
                  })()}
                  </>)}
                  {/* [18] Предложенные действия — отдельные боксы (result-item) внутри общего бокса;
                      Stage 11: по одному результату на каждое действие из перечня LLM
                      (fallback на старый одиночный формат — см. analysisResults) */}
                  <div className="proposed-actions">
                    <span className="box-label">Предложенные действия (проверка DVE)</span>
                    {resultItems.length === 0 ? (
                      <div className="proposed-empty">Действий не предложено</div>
                    ) : resultItems.map((r, index) => {
                    const validationBadge = resultValidationBadge(r);
                    const mark = manualRuns[r.action];
                    const responseState = mark?.state || r.execution?.state;
                    const recordedAttempt = mark || responseState || r.execution?.mode === 'real';
                    const executionBadge = recordedAttempt
                      ? { cls: 'badge-pending', text: reactionStateLabel(responseState) }
                      : resultExecutionBadge(r);
                    const canPrepare = PLAYBOOK_ACTIONS.includes(r.action) && !foreignOwner && !incidentClosed && analysis?.version === analysisVersion && (
                      resultNeedsConfirmation(r) || canRunAction(r, {
                        isAdmin,
                        username: user?.username || null,
                        ownerUsername: incidentDetail?.analyst?.username || null,
                        incidentClosed,
                      })
                    );
                    return (
                      <div className="result-item" key={`${r.action || 'result'}-${index}`}>
                        <div className="result-head-row">
                          <span className="result-action">{r.action || 'действие'}</span>
                          <b className={validationBadge.cls}>{validationBadge.text}</b>
                          <b className={executionBadge.cls}>{executionBadge.text}</b>
                          {(!mark || (r.action === 'terminate_vpn' && vpnRestored)) && canPrepare && (
                            <button
                              className="exec-btn exec-run"
                              onClick={() => prepareAction(r.action)}
                              disabled={actionBlocked}
                            >
                              {actionPlans.some(plan => plan.action === r.action)
                                ? 'Открыть маршрут'
                                : 'Подготовить маршрут'}
                            </button>
                          )}
                        </div>
                        {/* [3] Русская расшифровка кода действия */}
                        <div className="result-action-ru">{actionRuDescription(r.action)}</div>
                        {/* [1] Описание сценария из БД (playbook_description, stage-14) */}
                        {r.execution?.playbook_description && (
                          <small className="playbook-desc">Сценарий: {r.execution.playbook_description}</small>
                        )}
                        {formatPlaybookSteps(r.execution?.playbook_steps).length > 0 && (
                          <div className="result-steps">
                            <label>Шаги сценария</label>
                            <ol>
                              {formatPlaybookSteps(r.execution.playbook_steps).map((line, i) => (
                                <li key={i}>{line}</li>
                              ))}
                            </ol>
                          </div>
                        )}
                        {(r.validation?.reason || r.execution?.reason) && (
                          <small className="result-reason">{r.validation?.reason || r.execution?.reason}</small>
                        )}
                      </div>
                    );
                  })}
                  </div>
                  {/* [15] Сырой JSON убран под сворачиваемый блок: технические данные
                      не должны сбивать с толку — человекочитаемая часть (бейджи DVE,
                      русские описания, reason) остаётся сверху */}
                  <details className="result-raw">
                    <summary>Технические данные (JSON)</summary>
                    <pre>{JSON.stringify(analysis.results ?? analysis.execution, null, 2)}</pre>
                  </details>
                </div>
              )}

              <div className="playbook-actions-box">
                <div className="box-label-row">
                  <span className="box-label">Действия playbook</span>
                  {Object.keys(manualRuns).length > 0 && (
                    <button className="link-btn" onClick={resetActionMarks} disabled={actionBlocked}>
                      Сбросить реакции
                    </button>
                  )}
                </div>
                <button type="button" className="pb-action-btn"
                  disabled={!!triageMark || actionBlocked}
                  onClick={() => prepareAction('collect_evidence')}>
                  {collectPlan ? 'Сбор артефактов · открыть маршрут' : 'Сбор артефактов'}
                </button>
                {currentTriage && (
                  <TriageArtifacts key={`${selected.id}:${analysisVersion}:${triageMark.attempt_id}`}
                    incidentId={selected.id} attemptId={triageMark.attempt_id}
                    state={triageMark.triage_state} />
                )}
                <div className="playbook-actions-grid">
                  {PLAYBOOK_ACTIONS.filter(action => action !== 'collect_evidence').map(action => {
                    const mark = action === 'terminate_vpn' && vpnRestored ? null : manualRuns[action];
                    const hasPlan = actionPlans.some(plan => plan.action === action &&
                      (action !== 'terminate_vpn' || vpnPlanHasVerifiedRoute(plan)));
                    return (
                      <button
                        key={action}
                        className={`pb-action-btn${mark ? ' done' : ''}`}
                        onClick={() => prepareAction(action)}
                        disabled={!!mark || actionBlocked}
                        title={mark ? reactionStateLabel(mark.state) : actionRuDescription(action)}
                      >
                        {actionShortLabel(action)}{hasPlan ? ' · открыть маршрут' : ''}
                      </button>
                    );
                  })}
                </div>
                {Object.keys(manualRuns).length > 0 && (
                  <div className="playbook-actions-done">
                    {Object.entries(manualRuns).map(([action, info]) => (
                      <span key={action} className="chip">
                        {actionShortLabel(action)} — {info?.triage_profile === TRIAGE_PROFILE &&
                              info?.state === 'manager_accepted' ? 'см. статус отчёта' : reactionStateLabel(info?.state)}
                        {info?.target ? ` · ${info.target}` : ''}
                      </span>
                    ))}
                  </div>
                )}
                {showVpnAccess && (
                  <VpnAccess key={`${selected.id}:${vpnMark.attempt_id}`} incidentId={selected.id}
                    attemptId={vpnMark.attempt_id} disabled={!!executeBusy || statusBusy}
                    onUpdated={refreshVpnAttempt} />
                )}
                <small className="playbook-actions-hint">
                  Сначала проверяются цель и агент. Команда не отправляется, пока вы не проверите сохранённый маршрут.
                </small>
              </div>

              <ActionPlanPreview
                plan={previewPlan}
                version={analysisVersion}
                isAdmin={isAdmin}
                busy={actionBlocked}
                onCancel={() => setActionPreview(null)}
                onDispatch={dispatchAction}
              />

              <div className="section">
                <label>Хронология событий {(incidentDetail?.events || []).length}</label>
                {(incidentDetail?.events || []).length ? (
                  <div className="timeline">
                    {incidentDetail.events.map(ev => (
                      <div className="timeline-item" key={ev.id ?? `${ev.timestamp}-${ev.source}-${ev.event_type}`}>
                        <div className="timeline-time">{formatDate(ev.timestamp)}</div>
                        <div className="timeline-body">
                          <div className="timeline-row">
                            <strong>{ev.event_type || 'Событие'}</strong>
                            {ev.source && <span className="chip">{ev.source}</span>}
                          </div>
                          <div className="timeline-meta">
                            {ev.user && <span>Пользователь: <b>{ev.user}</b></span>}
                            {ev.src_ip && <span>IP: <b>{ev.src_ip}</b></span>}
                            {ev.criticality_level !== null && ev.criticality_level !== undefined && <span>Критичность: <b>{ev.criticality_level}</b></span>}
                          </div>
                          {ev.raw_message && (
                            <details>
                              <summary>Исходное сообщение</summary>
                              <pre>{ev.raw_message}</pre>
                            </details>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : !detailLoading ? <div className="detail-hint">События не найдены.</div> : null}
              </div>

              {/* Итоговый Summary оператора (фидбек заказчика 2026-11-18):
                  сохраняется при закрытии через диалог, отображается в карточке
                  рядом с историей анализов */}
              {incidentDetail?.summary && (
                <div className="section">
                  <label>Summary</label>
                  <div className="incident-summary">{incidentDetail.summary}</div>
                </div>
              )}

              <div className="section">
                <label>История анализов {(incidentDetail?.analyses || []).length}</label>
                {(incidentDetail?.analyses || []).length ? (
                  <div className="history-list">
                    {incidentDetail.analyses.map(a => {
                      // [6] бейдж источника анализа: initiated_by из response_raw
                      const badge = initiatedByBadge(a);
                      // [3] русские расшифровки действий из recommended_action («block_ip, isolate_host»)
                      const actionCodes = recommendedActionCodes(a.recommended_action);
                      // [18] вердикт LLM из структурированного ответа (response_raw.recommendation,
                      // у записей истории может быть строкой JSON — structuredAnalysis распарсит)
                      const verdict = structuredAnalysis({ response_raw: a.response_raw }).verdict;
                      return (
                        <div className="history-item" key={a.id}>
                          <div className="history-head"><span>{formatDate(a.created_at)}</span></div>
                          <div className="history-meta">
                            {badge && <span className={`initiated-badge ${badge.cls}`} title={badge.title}>{badge.text}</span>}
                            {verdict && <span className="chip">{verdict}</span>}
                            {a.attack_type && <span className="chip accent">{a.attack_type}</span>}
                            {a.confidence != null && <span className="chip">Уверенность: {confPct(a.confidence)}</span>}
                          </div>
                          {a.recommended_action && (
                            <div className="history-action">
                              Действие: {a.recommended_action}
                              {actionCodes.length > 0 && (
                                <div className="history-action-ru">
                                  {actionCodes.map((code, i) => <div key={`${code}-${i}`}>{actionRuDescription(code)}</div>)}
                                </div>
                              )}
                            </div>
                          )}
                          {a.explanation && <p>{a.explanation}</p>}
                        </div>
                      );
                    })}
                  </div>
                ) : !detailLoading ? <div className="detail-hint">Анализов ещё не было — запустите интеллектуальный анализ.</div> : null}
              </div>
            </>}
          </div>
        </section>
      </> : <section className="tab-content">
        {activeTab === 'analyses' && <AnalysesView onOpenIncident={openIncidentFromTab} />}
        {activeTab === 'notifications' && <NotificationsView />}
        {activeTab === 'audit' && <AuditView />}
        {activeTab === 'rules' && <RulesView notify={showToast} toastError={showErrorToast} isAdmin={isAdmin} />}
        {activeTab === 'playbooks' && <PlaybooksView notify={showToast} toastError={showErrorToast} isAdmin={isAdmin} />}
        {/* [23] Реальные реакции на ВМ актива (Wazuh active response) */}
        {activeTab === 'responses' && <ResponsesView request={request} />}
      </section>}

      <footer><span>Intelligent Incident Processing System · Prototype 1.0</span><span>LLM · PostgreSQL</span></footer>
    </main>

      {/* Диалог итогового Summary при закрытии инцидента (фидбек заказчика
          2026-11-18): резюме предзаполняется из последнего анализа LLM,
          редактируется оператором и сохраняется в таску */}
      {summaryDialog && (
        <div className="summary-overlay" onClick={() => setSummaryDialog(null)}>
          <div className="summary-dialog" onClick={e => e.stopPropagation()}>
            <label>Summary — итоговое резюме инцидента #{selected.id}</label>
            <textarea
              className="summary-input"
              rows={7}
              value={summaryDialog.draft}
              onChange={e => setSummaryDialog({ draft: e.target.value })}
              placeholder="Итоговое резюме инцидента (предзаполнено из последнего анализа LLM)"
              autoFocus
            />
            <div className="summary-actions">
              <button className="summary-cancel" onClick={() => setSummaryDialog(null)}>Отмена</button>
              <button
                className="primary summary-confirm"
                disabled={statusBusy}
                onClick={() => submitStatus('closed', summaryDialog.draft.trim() || null)}
              >
                {statusBusy ? 'Сохранение…' : 'Сохранить Summary и закрыть'}
              </button>
            </div>
          </div>
        </div>
      )}
  </div>
}
