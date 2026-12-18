import React from 'react';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import App from './App.jsx';
import { request } from './api.js';
import { TRIAGE_PROFILE, TriageArtifacts } from './components/TriageArtifacts.jsx';

vi.mock('./api.js', () => ({ request: vi.fn() }));
afterEach(() => { request.mockReset(); vi.useRealTimers(); });
const summary = { id: 11, title: 'Синтетический инцидент', status: 'new', severity: 'low' };
const second = { ...summary, id: 22, title: 'Другой инцидент' };
const mark = {attempt_id: 73, triage_profile: TRIAGE_PROFILE, triage_state: 'awaiting', state: 'manager_accepted'};
const artifacts = [{
  kind:'os_summary', label:'not rendered', data:{distribution:'kali',release:'2026.1',kernel:'6.12.0-kali-amd64',architecture:'x86_64',path:'/hidden.txt'},
},{kind:'event_metadata', data:[{channel:'system_journal',source:'cron.service',event_id:null,priority:4,
  occurred_at:'2026-01-01T12:00:00Z',message:'not rendered'}]},
{kind:'event_channels',data:[{channel:'system_journal',available:true,sample_count:1}]},
{kind:'service_state',data:[{service:'wazuh-agent.service',state:'active'}]}];

it('passes analyst preparation through one explicit review and waits for the actual report', async () => {
  let plan, sent=false, resolveReport;
  const firstReport=new Promise(resolve=>{resolveReport=resolve;});
  request.mockImplementation(async (path, options) => {
    switch(path) {
      case '/incidents/page?limit=50&offset=0': return {items:[summary],total:1,limit:50,offset:0,summary:{total:1}};
      case '/health': return {status:'ok'};
      case '/incidents/11': return {...summary,events:[],analyses:[],analysis_version:0,
        action_plans: plan?[plan]:[],manual_actions:sent?{collect_evidence:mark}:{}};
      case '/incidents/11/prepare-action':
        expect(JSON.parse(options.body)).toEqual({action:'collect_evidence',analysis_version:0});
        plan={id:12,action:'collect_evidence',analysis_version:0,requires_confirmation:false,target:'11',
          asset_name:'Kali Lab',agent_id:'017',agent_name:'Agent Lab'};
        return {plan};
      case '/incidents/11/execute-action':
        expect(JSON.parse(options.body)).toEqual({action:'collect_evidence',analysis_version:0,plan_id:12});
        sent=true; plan=null;
        return {execution:{state:'manager_accepted',executed:false}};
      case '/incidents/11/triage/73': return firstReport;
      default: throw Error(path);
    }
  });
  render(<App user={{username:'operator',role:'analyst'}} />);
  fireEvent.click(await screen.findByRole('button',{name:/#11 ·/}));
  const prepare=await screen.findByRole('button',{name:'Подготовить сбор артефактов Linux'});
  await waitFor(()=>expect(prepare).toBeEnabled());
  fireEvent.click(prepare);
  const preview=await screen.findByRole('region',{name:'Маршрут реагирования'});
  expect(sent).toBe(false);
  expect(within(preview).getByText(/Kali Lab/)).toBeVisible();
  expect(within(preview).getByText(/Agent Lab/)).toBeVisible();
  fireEvent.click(within(preview).getByRole('button',{name:'Отправить команду'}));
  const pane=await screen.findByRole('region',{name:'Метаданные Linux'});
  expect(within(pane).getByRole('status')).toHaveTextContent('Ожидание отчёта');
  await act(async()=>resolveReport({attempt_id:73,state:'collected',artifacts,errors:[]}));
  expect(within(pane).getByRole('status')).toHaveTextContent('Отчёт получен');
  expect(within(pane).getByText('6.12.0-kali-amd64')).toBeVisible();
  expect(within(pane).getByText('cron.service')).toBeVisible();
  expect(within(pane).getByText('Событий в выборке')).toBeVisible();
  expect(within(pane).getByText('wazuh-agent.service')).toBeVisible();
  expect(within(pane).queryByText('ID', {exact:true})).toBeNull();
  expect(within(pane).queryByText('not rendered')).toBeNull();
  expect(within(pane).queryByText('/hidden.txt')).toBeNull();
});

it('does not confuse a missing report with success, retries, then stops at a terminal failure', async () => {
  vi.useFakeTimers();
  const requester=vi.fn().mockRejectedValueOnce(Error('missing private detail'))
    .mockResolvedValueOnce({attempt_id:73,state:'failed',errors:['report_timeout','arbitrary private text']});
  render(<TriageArtifacts incidentId={11} attemptId={73} state="awaiting" requester={requester} />);
  await act(async()=>{});
  expect(screen.getByRole('status')).toHaveTextContent('Ожидание отчёта');
  expect(screen.getByText('Отчёт пока недоступен.')).toBeVisible();
  await act(async()=>{await vi.advanceTimersByTimeAsync(3000);});
  expect(screen.getByRole('status')).toHaveTextContent('Не удалось собрать');
  expect(screen.getByText('Отчёт не поступил вовремя')).toBeVisible();
  expect(screen.queryByText('arbitrary private text')).toBeNull();
  await act(async()=>{await vi.advanceTimersByTimeAsync(61000);});
  expect(requester).toHaveBeenCalledTimes(2);
});

it('ignores a late report after switching cards and does not poll a legacy snapshot', async () => {
  let resolveReport, signal;
  const firstReport=new Promise(resolve=>{resolveReport=resolve;});
  request.mockImplementation(async (path, options) => {
    switch(path) {
      case '/incidents/page?limit=50&offset=0': return {items:[summary,second],total:2,limit:50,offset:0,summary:{total:2}};
      case '/health': return {status:'ok'};
      case '/incidents/11': return {...summary,events:[],analyses:[],analysis_version:0,action_plans:[],manual_actions:{collect_evidence:mark}};
      case '/incidents/11/triage/73': signal=options.signal; return firstReport;
      case '/incidents/22': return {...second,events:[],analyses:[],analysis_version:0,action_plans:[],manual_actions:{collect_evidence:{state:'manager_accepted',snapshot:{severity:'old'}}}};
      default: throw Error(path);
    }
  });
  render(<App user={{username:'operator',role:'analyst'}} />);
  fireEvent.click(await screen.findByRole('button',{name:/#11 ·/}));
  await waitFor(()=>expect(signal).toBeDefined());
  fireEvent.click(await screen.findByRole('button',{name:/#22 ·/}));
  await waitFor(()=>expect(signal.aborted).toBe(true));
  await act(async()=>resolveReport({attempt_id:73,state:'collected',artifacts}));
  expect(screen.queryByRole('region',{name:'Метаданные Linux'})).toBeNull();
  expect(request.mock.calls.filter(([path])=>path.includes('/triage/'))).toHaveLength(1);
});

it('rejects a response for another attempt and hides fields from a failed report', async () => {
  vi.useFakeTimers();
  const requester = vi.fn()
    .mockResolvedValueOnce({attempt_id: 74, state: 'collected', artifacts})
    .mockResolvedValueOnce({attempt_id: 73, state: 'failed', artifacts, errors: ['report_invalid']});
  render(<TriageArtifacts incidentId={11} attemptId={73} state="awaiting" requester={requester} />);
  await act(async()=>{});
  expect(screen.getByRole('status')).toHaveTextContent('Ожидание отчёта');
  expect(screen.queryByText('cron.service')).toBeNull();
  await act(async()=>{await vi.advanceTimersByTimeAsync(3000);});
  expect(screen.getByText('Отчёт не прошёл проверку')).toBeVisible();
  expect(screen.queryByText('cron.service')).toBeNull();
});
