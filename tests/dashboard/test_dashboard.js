'use strict';
// Small DOM stub exercises report handling and interrupted scan monitoring.
const assert = require('assert');
const fs = require('fs');
const vm = require('vm');
const nodes = {};
function node(id='') {
  return {value:id.includes('Filter')?'all':'', textContent:'', dataset:{}, children:[],
    addEventListener(type, fn){this[type]=fn;}, setAttribute(){},
    replaceChildren(...items){this.children=items;}, append(...items){this.children.push(...items);},
    click(){}, showModal(){}, close(){}};
}
const document = {getElementById(id){return nodes[id] ||= node(id);}, createElement(){return node();},
  createTextNode(text){return {textContent:text};}, documentElement:{dataset:{}}};
const saved = {};
const storage = {getItem(k){return saved[k] || null;}, setItem(k,v){saved[k]=v;}, removeItem(k){delete saved[k];}};
const ctx = {document, localStorage:storage, sessionStorage:storage, console, Date, JSON,
  setTimeout(fn){fn();}, setInterval(){return 1;}, clearInterval(){}, URL, Blob};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(__dirname+'/../../src/security_auditor/dashboard/assets/app.js','utf8') +
  '\nthis.test={loadReport,monitor,setActive(id){activeJob=id;},active(){return activeJob;}};', ctx);
ctx.test.loadReport(JSON.stringify({analysis:{analysis_complete:false}, findings:[]}), 'report.json');
assert.match(nodes.notice.textContent, /incomplete/i);
ctx.test.loadReport('bad json', 'bad.json');
assert.match(nodes.notice.textContent, /previous report was kept/i);
assert.strictEqual(nodes.totalCount.textContent, 0);

(async () => {
  let attempts = 0;
  ctx.fetch = async () => {
    if (++attempts === 1) throw Error('offline');
    return {ok:true, json:async()=>({state:'cancelled'})};
  };
  ctx.test.setActive('job');
  await ctx.test.monitor('job');
  assert.strictEqual(attempts, 2);
  assert.strictEqual(ctx.test.active(), null);
  assert.match(nodes.scanStatus.textContent, /cancelled/i);
  ctx.fetch = async () => ({ok:false, status:404, json:async()=>({error:'missing'})});
  ctx.test.setActive('missing');
  await ctx.test.monitor('missing');
  assert.match(nodes.scanStatus.textContent, /server may have restarted/i);
  console.log('Dashboard report handling and reconnection: passed');
})().catch(error => {console.error(error); process.exitCode=1;});
