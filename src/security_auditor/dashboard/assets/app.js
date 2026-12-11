'use strict';
const $ = id => document.getElementById(id);
let records = [], selected = -1, loaded = false, reportTarget = null, currentReport = null, activeJob = null, scanStarted = 0, ticker = null, reconnecting = false, cancelling = false;
const validObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const str = (v, fallback = '—') => v === undefined || v === null || v === '' ? fallback : String(v);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
const severity = f => str(f.severity, 'UNKNOWN').toUpperCase();
const tier = f => str(f.tier, 'unknown').toLowerCase();
const badgeClass = x => ['critical','high','medium','low'].includes(x.toLowerCase()) ? x.toLowerCase() : 'other';
const shortPath = n => n?.file_path === '.' && reportTarget?.endsWith('.py') ? reportTarget : str(n?.file_path || n?.location);
function showNotice(text, kind='') { const notice=$('notice'); notice.className='notice'+(kind ? ' '+kind : ''); notice.hidden=kind!=='error'; notice.textContent=kind==='error' ? text : ''; }
function parseReport(raw) {
  const doc = JSON.parse(raw);
  if (!Array.isArray(doc) && (!validObject(doc) || !Array.isArray(doc.findings))) throw Error('Expected a GUN JSON array or an object with a findings array.');
  const list = Array.isArray(doc) ? doc : doc.findings;
  if (list.some(x => !validObject(x))) throw Error('Every finding must be an object.');
  return {list, analysis: Array.isArray(doc) ? null : doc.analysis, document: doc};
}
function loadReport(raw, name, isDemo=false, scanTarget=null) {
  try {
    const parsed = parseReport(raw); records=parsed.list; loaded=true; selected=-1; reportTarget=scanTarget; currentReport=parsed.document; $('exportJson').disabled=false; $('exportSarif').disabled=false;
    $('searchInput').value=''; $('severityFilter').value='all'; $('tierFilter').value='all';
    $('reportTitle').textContent=isDemo ? 'Example report' : name;
    $('reportMeta').replaceChildren(document.createTextNode(isDemo?'Example':'Local report'),el('span','',records.length + (records.length===1?' finding':' findings')));
    $('totalCount').textContent=records.length; $('criticalCount').textContent=records.filter(f=>severity(f)==='CRITICAL').length;
    $('highCount').textContent=records.filter(f=>severity(f)==='HIGH').length; $('mediumCount').textContent=records.filter(f=>severity(f)==='MEDIUM').length;
    $('lowCount').textContent=records.filter(f=>!['CRITICAL','HIGH','MEDIUM'].includes(severity(f))).length;
    $('totalHint').textContent=records.length===1?'1 finding in report':`${records.length} findings in report`;
    const complete = parsed.analysis && typeof parsed.analysis === 'object' ? JSON.stringify(parsed.analysis) : '';
    const incomplete = parsed.analysis?.analysis_complete === false;
    showNotice(incomplete ? 'Scan incomplete. Findings are shown, but some analysis did not finish.' : isDemo ? 'Example report · One finding from the included GUN vulnerable example. Paths have been shortened.' : `Loaded ${name} locally. Findings require review.${complete ? ' Analysis metadata is included in the report.' : ''}`,incomplete?'error':isDemo?'demo':'');
    render();
  } catch(err) { showNotice(`Could not open report: ${err.message}. The previous report was kept.`, 'error'); }
}
function matching(f) {
  const q=$('searchInput').value.trim().toLowerCase(), sev=$('severityFilter').value, t=$('tierFilter').value;
  const text=[f.finding_id,f.cwe,f.category,f.source?.symbol_name,f.sink?.symbol_name,f.source?.file_path,f.sink?.file_path].map(v=>str(v,'')).join(' ').toLowerCase();
  const sm=sev==='all'||severity(f)===sev||(sev==='other'&&!['CRITICAL','HIGH','MEDIUM','LOW'].includes(severity(f)));
  const tm=t==='all'||tier(f)===t||(t==='other'&&!['strict','conditional','audit'].includes(tier(f)));
  return text.includes(q)&&sm&&tm;
}
function title(f) { return `${str(f.cwe,'Unclassified')} · ${str(f.sink?.symbol_name, str(f.category,'Finding'))}`; }
function render() {
  const matches=records.map((f,i)=>({f,i})).filter(({f})=>matching(f));
  if (selected !== -1 && !matches.some(x=>x.i===selected)) selected=-1;
  $('resultCount').textContent=matches.length; $('listFoot').textContent=loaded ? `${matches.length} of ${records.length} findings`:'No report loaded';
  const container=$('findings'); container.replaceChildren();
  if (!matches.length) { const box=el('div','empty'); box.append(el('strong','',loaded?(records.length?'No matching findings':'No findings in this report'):'Nothing to review yet'),el('p','',loaded?(records.length?'Try another search or filter.':'An empty report is not proof of security.'):'Open a JSON report or load the example to get started.')); container.append(box); }
  for(const {f,i} of matches) { const button=el('button','finding-row'+(selected===i?' selected':'')); button.type='button'; button.setAttribute('aria-pressed',String(selected===i)); const info=el('div'); info.append(el('span','finding-id',str(f.finding_id,`FINDING ${i+1}`)),el('span','finding-name',title(f)),el('span','finding-path',`${shortPath(f.sink)}${f.sink?.line_no ? ':'+f.sink.line_no : ''}`)); button.append(info,el('span','badge '+badgeClass(severity(f)),severity(f))); button.addEventListener('click',()=>{selected=i;render();}); container.append(button); }
  renderDetail();
}
function renderDetail() {
  const panel=$('detailBody'); panel.replaceChildren();
  if(selected<0) { panel.className='detail-empty'; $('detailIndex').textContent='—'; panel.append(el('strong','','Select a finding'),el('p','','Source, sink and evidence will appear here.')); return; }
  panel.className='detail-body'; const f=records[selected]; $('detailIndex').textContent=String(selected+1).padStart(2,'0')+' / '+String(records.length).padStart(2,'0');
  panel.append(el('div','section-kicker',str(f.finding_id, 'FINDING')),el('h3','detail-title',title(f)),el('div','detail-sub',str(f.category,'Category not provided').replaceAll('_',' ')));
  const badges=el('div','detail-badges');badges.append(el('span','badge '+badgeClass(severity(f)),severity(f)),el('span','tier',`Evidence: ${tier(f)}`));if(f.priority||f.triage_score) badges.append(el('span','tier',`Priority: ${str(f.priority||f.triage_score)}`));panel.append(badges);
  const flow=el('div','detail-section');flow.append(el('div','detail-label','Source and sink'));
  for(const [label,node] of [['SOURCE',f.source],['SINK',f.sink]]){const row=el('div','flow-row');row.append(el('span','flow-node'));const body=el('div');body.append(el('div','section-kicker',label),el('strong','',str(node?.symbol_name,'Not provided')),el('small','',`${shortPath(node)}${node?.line_no ? ':'+node.line_no : ''}`));row.append(body);flow.append(row);}panel.append(flow);
  const code=f.sink?.code_snippet || f.source?.code_snippet;if(code){const sec=el('div','detail-section');sec.append(el('div','detail-label',f.sink?.code_snippet?'Code at sink':'Code at source'),el('pre','code',str(code)));panel.append(sec);}
  if(Array.isArray(f.taint_path)&&f.taint_path.length){const sec=el('div','detail-section');sec.append(el('div','detail-label',`Data flow · ${f.taint_path.length} steps`));f.taint_path.forEach((step,i)=>{const row=el('div','flow-row');row.append(el('span','flow-node'));const body=el('div');body.append(el('strong','',`${i+1}. ${str(step.node || step.symbol || step.symbol_name,'Step')}`),el('small','',`${str(step.kind,'')}  ${str(step.location || step.file_path,'')}`));row.append(body);sec.append(row)});panel.append(sec);}
  const note=el('div','detail-section');note.append(el('div','detail-label','Evidence'),el('p','evidence-note',Array.isArray(f.evidence)&&f.evidence.length ? f.evidence.map(x=>str(x.kind,'evidence').replaceAll('_',' ')).join(' · ') : 'No evidence details supplied in this report.'));panel.append(note);
}
$('fileInput').addEventListener('change',async e=>{const f=e.target.files[0]; if(!f)return; try{if(f.size>25*1024*1024)throw Error('File exceeds the 25 MB limit');loadReport(await f.text(),f.name);}catch(err){showNotice(`Could not open report: ${err.message}. The previous report was kept.`,'error');}e.target.value='';});
$('demoButton').addEventListener('click',async()=>{try{const r=await fetch('example.json');if(!r.ok)throw Error('Example report unavailable');loadReport(await r.text(),'example.json',true)}catch(err){showNotice(`Could not load example: ${err.message}. Start the local server to use the example.`,'error')}});
for(const id of ['searchInput','severityFilter','tierFilter'])$(id).addEventListener(id==='searchInput'?'input':'change',render);
$('helpButton').addEventListener('click',()=>$('helpDialog').showModal());$('closeHelp').addEventListener('click',()=>$('helpDialog').close());$('helpDone').addEventListener('click',()=>$('helpDialog').close());

function setTheme(mode) {
  document.documentElement.dataset.theme = mode;
  $('themeToggle').textContent = mode === 'dark' ? 'Light' : 'Dark';
  $('themeToggle').setAttribute('aria-label', mode === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
  try { localStorage.setItem('gun-dashboard-theme', mode); } catch (_) {}
}
let savedTheme = 'light';
try { savedTheme = localStorage.getItem('gun-dashboard-theme') || 'light'; } catch (_) {}
setTheme(savedTheme === 'dark' ? 'dark' : 'light');
$('themeToggle').addEventListener('click', () => setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'));
async function post(path, data) {
  const response = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(data)});
  const payload = await response.json();
  if (!response.ok) throw Error(payload.error || `Request failed (${response.status})`);
  return payload;
}
for (const [id, kind] of [['browseFolder','directory'], ['browseFile','file']]) {
  $(id).addEventListener('click', async () => {
    $(id).disabled = true;
    try { const result = await post('/api/pick', {kind}); if (result.path) $('scanPath').value = result.path; }
    catch (err) { $('scanStatus').textContent = `Could not open chooser: ${err.message}`; }
    finally { $(id).disabled = false; }
  });
}
function setScanning(running) {
  $('scanButton').disabled = running; $('scanPath').disabled = running;
  $('browseFolder').disabled = running; $('browseFile').disabled = running;
  $('cancelButton').hidden = !running; $('cancelButton').disabled = running && !activeJob;
  $('cancelButton').textContent = 'Cancel scan';
  $('scanButton').textContent = running ? 'Scanning…' : 'Run scan';
  if (ticker) clearInterval(ticker);
  if (running) {
    const tick = () => { if (activeJob && !reconnecting && !cancelling) $('scanStatus').textContent = `Scanning locally · ${Math.floor((Date.now()-scanStarted)/1000)}s elapsed. You can cancel at any time.`; };
    tick(); ticker = setInterval(tick, 1000);
  }
}
async function monitor(jobId) {
  while (activeJob === jobId) {
    try {
      const response = await fetch(`/api/jobs/${jobId}`, {cache:'no-store'});
      const job = await response.json();
      if (response.status === 404) {
        activeJob=null; reconnecting=false; cancelling=false;
        try {sessionStorage.removeItem('gun-active-scan');} catch (_) {}
        setScanning(false); $('scanStatus').textContent='Scan no longer available. The server may have restarted; start a new scan.'; return;
      }
      if (!response.ok) throw Error(job.error || 'Unable to check scan status.');
      reconnecting=false;
      if (['completed','incomplete','failed','cancelled'].includes(job.state)) {
        activeJob=null; cancelling=false; try {sessionStorage.removeItem('gun-active-scan');} catch (_) {}
        setScanning(false);
        if (job.state === 'completed' || job.state === 'incomplete') {
          loadReport(JSON.stringify(job.report), job.target, false, job.target);
          if (job.state === 'incomplete') {
            $('scanStatus').textContent='Scan incomplete. Review the report before drawing conclusions.';
            showNotice('Scan incomplete. Findings are shown, but some analysis did not finish.', 'error');
          } else {
            const count=job.report.findings.length;
            $('scanStatus').textContent=`Scan finished. ${count} ${count === 1 ? 'finding' : 'findings'}. Dependency checks were not run.`;
          }
        } else $('scanStatus').textContent = job.state === 'cancelled' ? 'Scan cancelled. The previous report was kept.' : `Scan failed: ${job.error || 'Unknown error'}`;
        return;
      }
    } catch(err) {
      reconnecting=true;
      $('scanStatus').textContent=`Connection lost. Reconnecting to the scan… (${err.message})`;
    }
    await new Promise(resolve=>setTimeout(resolve,reconnecting?2000:800));
  }
}
$('scanForm').addEventListener('submit', async event => {
  event.preventDefault();
  const path=$('scanPath').value.trim();
  if (!path) { $('scanStatus').textContent='Choose a file or folder.'; return; }
  setScanning(true); $('scanStatus').textContent='Starting scan…';
  try {
    const result=await post('/api/scan',{path}); activeJob=result.id; scanStarted=Date.now();
    try {sessionStorage.setItem('gun-active-scan',JSON.stringify({id:activeJob,started:scanStarted,path}));} catch (_) {}
    setScanning(true); monitor(activeJob);
  } catch(err) { setScanning(false); $('scanStatus').textContent=`Could not start scan: ${err.message}`; }
});
$('cancelButton').addEventListener('click', async () => {
  if (!activeJob) return;
  cancelling=true;
  $('cancelButton').disabled=true; $('cancelButton').textContent='Cancelling…';
  $('scanStatus').textContent='Cancelling scan…';
  try { await post(`/api/jobs/${activeJob}/cancel`,{}); }
  catch(err) { cancelling=false; $('cancelButton').disabled=false; $('cancelButton').textContent='Cancel scan'; $('scanStatus').textContent=`Could not cancel scan: ${err.message}`; }
});
function download(data, name, type) {
  const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)+'\n'],{type}));
  const a=document.createElement('a'); a.href=url; a.download=name; a.click(); setTimeout(()=>URL.revokeObjectURL(url),1000);
}
$('exportJson').addEventListener('click',()=>{ if(currentReport) download(currentReport,'gun-report.json','application/json'); });
$('exportSarif').addEventListener('click',async()=>{
  if(!currentReport)return; const button=$('exportSarif');button.disabled=true;
  try { const sarif=await post('/api/export-sarif',{report:currentReport,target:reportTarget}); download(sarif,'gun-report.sarif','application/sarif+json'); }
  catch(err){showNotice(`Could not export SARIF: ${err.message}`, 'error');}
  finally{button.disabled=false;}
});
try {
  const pending=JSON.parse(sessionStorage.getItem('gun-active-scan') || 'null');
  if(pending && typeof pending.id==='string') {activeJob=pending.id;scanStarted=pending.started||Date.now();$('scanPath').value=pending.path||'';setScanning(true);monitor(activeJob);}
} catch (_) {}
