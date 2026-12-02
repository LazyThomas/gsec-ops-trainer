(function(){
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const KEY='gsec-practice-v1';let S={labs:{},quiz:{missed:[],seen:0,right:0,byDomain:{}},fc:{}};
try{const x=JSON.parse(localStorage.getItem(KEY));if(x)S=Object.assign(S,x)}catch(e){}
function save(){try{localStorage.setItem(KEY,JSON.stringify(S))}catch(e){}}
let tab='home',lab=null,quiz=null,fc=null;
const view=$('#view');
function setTab(t){tab=t;document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.t===t));render()}
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>{lab=null;quiz=null;fc=null;setTab(b.dataset.t)});
function shuf(a){a=a.slice();for(let i=a.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[a[i],a[j]]=[a[j],a[i]]}return a}
function render(){view.className='view';void view.offsetWidth;view.className='view';({home,labs:labsV,quiz:quizV,cards:cardsV})[tab]()}
/* HOME */
function home(){const tot=LABS.length,done=Object.values(S.labs).filter(v=>v>=1).length;const acc=S.quiz.seen?Math.round(100*S.quiz.right/S.quiz.seen):0;
 view.innerHTML=`<h1>GSEC Practice</h1><p class="mut">Hands-on labs and exam-style questions. Original scenarios written for personal study. Not for use in the exam room.</p>
 <div class="grid"><div class="card"><b>Labs</b><div class="mut small">${done} of ${tot} started and finished at least once</div><div class="bar" style="margin-top:8px"><i style="transform:scaleX(${done/tot})"></i></div></div>
 <div class="card"><b>Questions</b><div class="mut small">${S.quiz.seen} answered, ${acc}% correct, ${S.quiz.missed.length} to review</div><div class="bar" style="margin-top:8px"><i style="transform:scaleX(${acc/100})"></i></div></div></div>
 <h2>Start</h2><div class="row"><button class="btn pri" id="a1">Mixed quiz (20)</button><button class="btn" id="a2">Mock exam (50)</button><button class="btn" id="a3">Review missed (${S.quiz.missed.length})</button><button class="btn" id="a4">Open labs</button></div>
 <p class="mut small">Progress is saved in this browser on this device only.</p>`;
 $('#a1').onclick=()=>{tab='quiz';startQuiz(shuf(QB).slice(0,20),'Mixed quiz')};$('#a2').onclick=()=>{tab='quiz';startQuiz(shuf(QB).slice(0,50),'Mock exam')};
 $('#a3').onclick=()=>{const m=QB.filter((q,i)=>S.quiz.missed.includes(i));if(!m.length){alert('Nothing missed yet.');return}tab='quiz';startQuiz(shuf(m),'Review missed')};$('#a4').onclick=()=>setTab('labs')}
/* LABS */
function labsV(){if(lab)return labPage();
 view.innerHTML=`<h1>Labs</h1><p class="mut">${LABS.length} hands-on terminal labs. Each new variant changes the data, so answers can't be memorized.</p><div class="grid">`+LABS.map((d,i)=>`<button class="card item" data-i="${i}"><span class="tag">${esc(d.area)}</span><span class="tag">${S.labs[d.id]?'done '+S.labs[d.id]:'new'}</span><div style="margin-top:6px"><b>${esc(d.title)}</b></div><div class="mut small">${esc(d.ref)}</div></button>`).join('')+'</div>';
 view.querySelectorAll('.item').forEach(b=>b.onclick=()=>openLab(LABS[b.dataset.i]))}
function openLab(def,seed){const sd=seed||Math.floor(Math.random()*1e9);lab={def,seed:sd,L:createLab(def,sd),hist:[],hi:0,solved:{},shown:{}};setTab('labs')}
function labPage(){const{def,L}=lab;
 view.innerHTML=`<div class="row"><button class="btn" id="back">Back</button><button class="btn" id="nv">New variant</button></div><h1>${esc(def.title)}</h1><div class="mut small">${esc(def.ref)} · ${esc(def.area)}</div>
 <h2>Terminal</h2><div class="term"><pre id="out">Type help for the commands this lab supports.</pre><div class="ln"><span id="ps"></span><input id="cmd" type="text" autocapitalize="off" autocomplete="off" autocorrect="off" spellcheck="false" enterkeyhint="go" aria-label="Command"></div></div>
 <h2>Tasks <span class="mut small" id="cnt"></span></h2><div id="tasks"></div>`;
 $('#back').onclick=()=>{lab=null;render()};$('#nv').onclick=()=>openLab(def);
 const out=$('#out'),cmd=$('#cmd'),ps=$('#ps');const setP=()=>{try{ps.textContent=L.prompt()}catch(e){ps.textContent='$ '}};setP();
 cmd.addEventListener('keydown',e=>{if(e.key==='Enter'){const line=cmd.value;cmd.value='';lab.hist.push(line);lab.hi=lab.hist.length;let res='';
   try{if(line.trim()==='clear'){out.textContent='';setP();return}res=line.trim()==='help'?(L.help||''):runLine(L,line)}catch(err){res='error: '+err.message}
   out.textContent+='\n'+ps.textContent+line+(res!==''&&res!=null?'\n'+res:'');out.scrollTop=out.scrollHeight;setP()}
  else if(e.key==='ArrowUp'){if(lab.hi>0){lab.hi--;cmd.value=lab.hist[lab.hi]}e.preventDefault()}else if(e.key==='ArrowDown'){if(lab.hi<lab.hist.length-1){lab.hi++;cmd.value=lab.hist[lab.hi]}else{lab.hi=lab.hist.length;cmd.value=''}e.preventDefault()}});
 const T=$('#tasks');
 L.tasks.forEach((t,i)=>{const c=document.createElement('div');c.className='card';c.innerHTML=`<div><b>${i+1}.</b> ${esc(t.q)}</div><div class="slot"></div><div class="fb" hidden></div><div class="row" style="margin-top:8px"><button class="btn" data-a="hint">Walkthrough</button><button class="btn" data-a="show">Show answer</button></div>`;
  const slot=c.querySelector('.slot'),fb=c.querySelector('.fb');
  const say=(cls,msg)=>{fb.hidden=false;fb.className='fb '+cls;fb.innerHTML=msg};
  const win=()=>{lab.solved[i]=1;say('ok','Correct. '+esc(t.explain||''));const n=Object.keys(lab.solved).length;$('#cnt').textContent=`(${n}/${L.tasks.length})`;if(n===L.tasks.length){S.labs[def.id]=(S.labs[def.id]||0)+1;save()}};
  if(t.choices){slot.innerHTML=t.choices.map((x,k)=>`<button class="opt" data-k="${k}">${esc(x)}</button>`).join('');slot.querySelectorAll('.opt').forEach(b=>b.onclick=()=>{if(lab.solved[i])return;const k=+b.dataset.k;if(k===t.correct){b.classList.add('ok');win()}else{b.classList.add('bad');say('bad','Not quite. Try another option.')}})}
  else if(t.state){slot.innerHTML='<button class="btn pri">Check my work</button>';slot.firstChild.onclick=()=>{if(t.check())win();else say('bad','Not done yet. Run the command in the terminal first.')}}
  else{slot.innerHTML='<div class="row" style="flex-wrap:nowrap;margin-top:8px"><input type="text" placeholder="Your answer" autocapitalize="off" autocomplete="off" autocorrect="off" spellcheck="false"><button class="btn pri">Check</button></div>';const inp=slot.querySelector('input'),b=slot.querySelector('button');
   const go=()=>{const v=inp.value.trim().toLowerCase().replace(/\s+/g,' ');if(!v)return;const ok=t.answers.some(a=>String(a).trim().toLowerCase().replace(/\s+/g,' ')===v);if(ok)win();else say('bad','Not quite. Check the terminal output again.')};b.onclick=go;inp.onkeydown=e=>{if(e.key==='Enter')go()}}
  c.querySelector('[data-a=hint]').onclick=()=>say('info','Try these commands:<br><code>'+(t.walk&&t.walk.length?t.walk.map(esc).join('</code><br><code>'):'Read the question carefully; no command is needed.')+'</code>');
  c.querySelector('[data-a=show]').onclick=()=>say('info','Answer: <b>'+esc(t.choices?t.choices[t.correct]:t.state?'Run the walkthrough commands, then press Check my work.':t.answers.join(' or '))+'</b><br>'+esc(t.explain||''));
  T.appendChild(c)});$('#cnt').textContent=`(0/${L.tasks.length})`}
/* QUIZ */
function startQuiz(list,title){quiz={title,list,i:0,right:0,done:false};tab='quiz';document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.t==='quiz'));render()}
function quizV(){if(quiz)return quizQ();
 const doms=[...new Set(QB.map(q=>q.d))];
 view.innerHTML=`<h1>Questions</h1><p class="mut">${QB.length} original exam-style questions across all six books.</p><div class="grid">`+doms.map(d=>{const n=QB.filter(q=>q.d===d).length;return `<button class="card item" data-d="${esc(d)}"><b>${esc(d)}</b><div class="mut small">${n} questions</div></button>`}).join('')+`<button class="card item" id="all"><b>All domains, shuffled</b><div class="mut small">20 questions</div></button><button class="card item" id="mock"><b>Mock exam</b><div class="mut small">50 questions across all books</div></button><button class="card item" id="mis"><b>Review missed</b><div class="mut small">${S.quiz.missed.length} saved</div></button></div>`;
 view.querySelectorAll('[data-d]').forEach(b=>b.onclick=()=>startQuiz(shuf(QB.filter(q=>q.d===b.dataset.d)),b.dataset.d));
 $('#all').onclick=()=>startQuiz(shuf(QB).slice(0,20),'Mixed quiz');$('#mock').onclick=()=>startQuiz(shuf(QB).slice(0,50),'Mock exam');
 $('#mis').onclick=()=>{const m=QB.filter((q,i)=>S.quiz.missed.includes(i));if(!m.length){alert('Nothing missed yet.');return}startQuiz(shuf(m),'Review missed')}}
function quizQ(){const q=quiz;if(q.i>=q.list.length){const p=Math.round(100*q.right/q.list.length);view.innerHTML=`<h1>${esc(q.title)}</h1><div class="card"><b style="font-size:1.6rem">${q.right} / ${q.list.length}</b> (${p}%)<div class="mut small">${p>=72?'Above the 72% pass mark.':'Below the 72% pass mark. Review the missed ones.'}</div></div><div class="row"><button class="btn pri" id="again">Done</button></div>`;$('#again').onclick=()=>{quiz=null;render()};return}
 const it=q.list[q.i];const opts=shuf([{t:it.c,ok:1},...it.w.map(t=>({t}))]);const idx=QB.indexOf(it);
 view.innerHTML=`<div class="row"><span class="tag">${esc(it.d)}</span><span class="mut small">${q.i+1} of ${q.list.length}</span></div><div class="bar" style="margin:8px 0"><i style="transform:scaleX(${q.i/q.list.length})"></i></div><div class="card"><b>${esc(it.q)}</b></div><div id="o"></div><div id="f"></div>`;
 const o=$('#o');let answered=false;opts.forEach(x=>{const b=document.createElement('button');b.className='opt';b.textContent=x.t;b.onclick=()=>{if(answered)return;answered=true;S.quiz.seen++;
   if(x.ok){b.classList.add('ok');q.right++;S.quiz.right++;S.quiz.missed=S.quiz.missed.filter(m=>m!==idx)}else{b.classList.add('bad');[...o.children].find(c=>c.textContent===it.c).classList.add('ok');if(!S.quiz.missed.includes(idx))S.quiz.missed.push(idx)}
   save();$('#f').innerHTML=`<div class="fb ${x.ok?'ok':'bad'}">${x.ok?'Correct.':'Incorrect.'} ${esc(it.x||it.e)}</div><div class="row" style="margin-top:10px"><button class="btn pri" id="nx">${q.i+1<q.list.length?'Next':'Finish'}</button></div>`;$('#nx').onclick=()=>{q.i++;render()}};o.appendChild(b)})}
/* FLASHCARDS */
function cardsV(){if(!fc)fc={list:shuf(QB),i:0,back:false};const it=fc.list[fc.i];
 view.innerHTML=`<h1>Flashcards</h1><div class="mut small">${fc.i+1} of ${fc.list.length} · ${esc(it.d)}</div><button class="card flip item" id="c">${fc.back?'<div><b>'+esc(it.c)+'</b><div class="mut small" style="margin-top:8px">'+esc(it.x||it.e)+'</div></div>':esc(it.q)}</button><div class="row"><button class="btn" id="pv">Previous</button><button class="btn" id="fl">Flip</button><button class="btn pri" id="nx">Next</button><button class="btn" id="sh">Shuffle</button></div>`;
 $('#c').onclick=$('#fl').onclick=()=>{fc.back=!fc.back;cardsV()};$('#nx').onclick=()=>{fc.i=(fc.i+1)%fc.list.length;fc.back=false;cardsV()};$('#pv').onclick=()=>{fc.i=(fc.i+fc.list.length-1)%fc.list.length;fc.back=false;cardsV()};$('#sh').onclick=()=>{fc=null;cardsV()}}
render();
})();
