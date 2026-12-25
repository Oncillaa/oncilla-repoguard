import {scanRepository,formatReport,LIMITS,RULE_TEXT_RU} from './engine.mjs';
import {collectFiles,MAX_SELECTION} from './intake.mjs';
import {demoFiles} from './demo.mjs';
import {texts} from './i18n.mjs';
const $=id=>document.getElementById(id);
const el=(tag,cls='',value='')=>{const n=document.createElement(tag);if(cls)n.className=cls;if(value!=='')n.textContent=String(value);return n;};
const sev=['high','medium','low','info'],cat=['secret','config','dependencies','quality'];
const qs=new URLSearchParams(location.search);
let lang=['ru','en'].includes(qs.get('lang'))?qs.get('lang'):(navigator.language||'').startsWith('ru')?'ru':'en';
let state=null,mode='noData',selected=null,severity='all',category='all',seq=0,statusKey='',fileMode=false,busy=false,worker=null;
const t=k=>texts[lang][k]??k;
const ruleText=f=>(lang==='ru'&&RULE_TEXT_RU[f.ruleId])||f;
const badge=(word,cls='')=>el('span','pill '+cls,word);
function options(id,values,value){const sel=$(id);sel.replaceChildren(...['all',...values].map(k=>{const o=el('option','',t(k));o.value=k;return o;}));sel.value=value;}
function loc(f){return !f.path||f.path==='.'||f.path==='[repository]'?t('projectPath'):f.path+(f.line>0?':'+f.line:'');}
function announce(key=''){statusKey=key;$('status').textContent=(key?t(key):'')+(fileMode&&key==='loaded'?' '+t('solo'):'');}
function render(){
 document.documentElement.lang=lang;document.querySelectorAll('[data-i]').forEach(n=>{n.textContent=t(n.dataset.i);});
 $('lang').textContent=lang==='ru'?'EN':'RU';$('lang').setAttribute('aria-label',lang==='ru'?'Switch to English':'Переключить язык на русский');
 options('severity',sev,severity);options('category',cat,category);$('dataset-text').textContent=t(mode);announce(statusKey);
 const sig=state?Object.entries(state.signals):[];const report=state?.summary;
 const metrics=[['seen',report?.filesScanned],['find',state?.findings.length],['exposed',state?.findings.filter(f=>f.category==='secret').length],['markers',state?sig.filter(([,v])=>v===true).length:null]];
 $('metrics').replaceChildren(...metrics.map(([k,v],i)=>{const a=el('div','metric');a.append(el('span','stat-index','0'+(i+1)+' / RG'),el('b','m-number',v??'—'),el('span','metric-label',t(k)));return a;}));
 $('signals').replaceChildren(...(state?sig.map(([k,v])=>{const a=el('span','signal '+(v?'yes':''),(v?'✓ ':'– ')+t(k));a.setAttribute('aria-label',t(k)+': '+t(v?'present':'unseen'));return a;}):[el('div','note','—')]));
 $('manifests').replaceChildren(...(state?.manifests.length?state.manifests.map(m=>{const row=el('div','man-row');row.append(el('strong','path',m.path),el('span','note',m.ecosystem+(m.parsed===false?' · '+(lang==='ru'?'Не удалось разобрать':'Could not parse'):' · '+m.dependencyCount+' '+t('runtime')+' / '+m.devDependencyCount+' '+t('dev'))));return row;}):[el('div','note inset',t('non'))]));
 $('skips').textContent=state?t('skipped')+': '+report.filesSkipped+' / '+report.filesSeen:'';
 $('limits').textContent=t('limit')+': '+LIMITS.maxFiles+' '+t('items')+' · '+(LIMITS.maxFileBytes/1024)+' KiB '+t('perFile')+' · '+(LIMITS.maxTotalBytes/1048576)+' MiB '+t('total')+' · '+LIMITS.maxFindings+' '+t('findmax')+'.';
 for(const id of ['json-btn','md-btn','include-paths','severity','category'])$(id).disabled=!state||busy;
 $('clear').disabled=!state&&!busy;
 renderFindings();
}
function renderFindings(){
 const all=state?.findings||[];const visible=all.filter(f=>(severity==='all'||severity===f.severity)&&(category==='all'||category===f.category));
 if(!visible.some(f=>f.id===selected))selected=visible[0]?.id??null;
 $('list-summary').textContent=visible.length+' / '+all.length+' '+t('visible')+((state?.summary.findingsOmitted||0)>0?' · '+t('cap'):'');
 const holder=$('rows');
 if(!visible.length){holder.replaceChildren(el('p','empty',!state?t('emptyDetail'):all.length?t('noMatch'):t('none')));}
 else holder.replaceChildren(...visible.map(f=>{const r=el('button','row');r.type='button';r.dataset.id=f.id;r.setAttribute('aria-pressed',String(f.id===selected));const text=el('span');text.append(el('strong','',ruleText(f).title),el('span','path',loc(f)));const dot=el('span','dot '+f.severity);dot.setAttribute('aria-hidden','true');r.setAttribute('aria-label',t(f.severity)+': '+ruleText(f).title+', '+loc(f));r.append(dot,text,el('span','arrow','›'));return r;}));
 const f=visible.find(x=>x.id===selected),d=$('detail');if(!f){d.replaceChildren(el('p','empty',t('emptyDetail')));return;}
 const ft=ruleText(f),b=el('div','badges');b.append(badge(t(f.severity),f.severity),badge(t(f.category)),badge(f.ruleId));
 const location=el('div','location');location.append(el('span','over',t('loc')),el('span','path',loc(f)));
 const action=el('div','suggestion');action.append(el('span','over',t('action')),el('p','',ft.recommendation));
 d.replaceChildren(b,el('h4','',ft.title),el('p','description',ft.description),location,action);
}
function setReport(report,m,individual=false){$('include-paths').checked=false;state=report;mode=m;selected=null;category=severity='all';fileMode=individual;busy=false;render();}
function stopWorker(){if(worker){worker.terminate();worker=null;}}
function demo(){seq++;stopWorker();statusKey='';setReport(scanRepository(demoFiles()),'demo');}
$('demo-btn').addEventListener('click',demo);
$('clear').addEventListener('click',()=>{seq++;stopWorker();statusKey='blank';setReport(null,'noData');$('files-input').value='';$('folder-input').value='';});
$('lang').addEventListener('click',()=>{lang=lang==='ru'?'en':'ru';render();});
$('severity').addEventListener('change',e=>{severity=e.target.value;renderFindings();});
$('category').addEventListener('change',e=>{category=e.target.value;renderFindings();});
$('rows').addEventListener('click',e=>{const b=e.target.closest('button.row');if(!b)return;selected=b.dataset.id;renderFindings();const active=$('rows').querySelector('[aria-pressed="true"]');if(active)active.focus({preventScroll:true});if(matchMedia('(max-width:670px)').matches)document.querySelector('section.detail').scrollIntoView({block:'start'});});
$('folder-btn').addEventListener('click',()=>{if('webkitdirectory' in $('folder-input'))$('folder-input').click();else{announce('fallback');$('files-input').click();}});
$('files-btn').addEventListener('click',()=>$('files-input').click());
async function intake(input,directory){
 if(input.files?.length>MAX_SELECTION){input.value='';announce('tooMany');return;}
 const files=Array.from(input.files||[]);input.value='';if(!files.length)return;
 const token=++seq;stopWorker();state=null;mode='selection';busy=true;fileMode=false;statusKey='loading';render();
 try{const items=await collectFiles(files,{directory,active:()=>token===seq,onProgress:(a,b)=>{if(token===seq)$('status').textContent=t('loading')+': '+a+' / '+b;}});
 if(!items||token!==seq)return;
 $('status').textContent=lang==='ru'?'Анализ файлов на устройстве…':'Analysing files locally…';
 const w=new Worker(new URL('./worker.mjs',import.meta.url),{type:'module'});worker=w;
 function failed(){if(token!==seq||worker!==w)return;stopWorker();busy=false;state=null;statusKey='failed';render();}
 w.onerror=failed;
 w.onmessage=({data})=>{
   if(token!==seq||w!==worker)return;
   if(data.kind==='ready'){const result=data.report;statusKey=result.summary.filesScanned?'loaded':'noFiles';setReport(result,'selection',!directory);}
   else if(data.kind==='export')download(data.format,data.body);
   else if(data.kind==='failed')failed();
 };
 w.postMessage({kind:'scan',items});items.length=0;
 }catch(err){if(token!==seq)return;busy=false;statusKey=err instanceof RangeError?'tooMany':'failed';render();}
}
$('folder-input').addEventListener('change',e=>intake(e.target,true));$('files-input').addEventListener('change',e=>intake(e.target,false));
function save(format){if(!state||busy)return;const includePaths=$('include-paths').checked;if(worker){worker.postMessage({kind:'export',format,locale:lang,includePaths});return;}download(format,formatReport(state,format,{locale:lang,includePaths}));}
function download(format,s){const url=URL.createObjectURL(new Blob([s],{type:format==='json'?'application/json':'text/markdown;charset=utf-8'}));const a=el('a');a.href=url;a.download='repoguard-report.'+(format==='json'?'json':'md');document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),2000);announce('exported');}
$('json-btn').addEventListener('click',()=>save('json'));$('md-btn').addEventListener('click',()=>save('markdown'));
document.querySelector('a[href="#method"]').addEventListener('click',()=>{$('method').open=true;});
demo();
