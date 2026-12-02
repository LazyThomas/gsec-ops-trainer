/* ---------- shell: Linux and Windows ---------- */
function applyChmod(e,spec){
  if(/^[0-7]{3,4}$/.test(spec)){e.mode=parseInt(spec,8);return true}
  const m=spec.split(',');for(const part of m){const x=part.match(/^([ugoa]*)([+\-=])([rwxst]*)$/);if(!x)return false;
    const who=x[1]||'a';let bits=0;
    for(const w of who==='a'?'ugo':who){const sh=w==='u'?6:w==='g'?3:0;for(const p of x[3]){if(p==='r')bits|=4<<sh;if(p==='w')bits|=2<<sh;if(p==='x')bits|=1<<sh}}
    const mask=(who==='a'?'ugo':who).split('').reduce((s,w)=>s|(7<<(w==='u'?6:w==='g'?3:0)),0);
    if(x[2]==='+')e.mode|=bits;else if(x[2]==='-')e.mode&=~bits;else e.mode=(e.mode&~mask)|bits}
  return true}
function awkRun(a,text){const prog=a.slice(1).join(' ');const rows=text===''?[]:text.split('\n').map(l=>l.trim().split(/\s+/));
  let m;
  if((m=prog.match(/^\{\s*print\s+\$(\d+)\s*\}$/)))return rows.map(r=>r[m[1]-1]||'').join('\n');
  if((m=prog.match(/^\$(\d+)\s*==\s*"([^"]*)"\s*$/)))return rows.filter(r=>r[m[1]-1]===m[2]).map(r=>r.join(' ')).join('\n');
  if((m=prog.match(/^\$(\d+)\s*==\s*"([^"]*)"\s*\{\s*print\s+\$(\d+)\s*\}$/)))return rows.filter(r=>r[m[1]-1]===m[2]).map(r=>r[m[3]-1]).join('\n');
  if((m=prog.match(/^\{\s*s\+=\$(\d+)\s*\}\s*END\s*\{\s*print s\s*\}$/)))return String(rows.reduce((s,r)=>s+(+r[m[1]-1]||0),0));
  return "awk: supported forms are '{print $N}', '$N==\"x\"', '$N==\"x\"{print $M}', '{s+=$N} END{print s}'"}
function lsNames(fs,dir,all){return fs.children(dir).filter(e=>all||!fs.name(e).startsWith('.'))}
function baseLinux(L,a){const fs=L.fs;const c=a[0];
  if(c==='pwd')return fs.cwd;
  if(c==='whoami')return 'student';
  if(c==='echo')return a.slice(1).join(' ');
  if(c==='cd'){const t=a[1]||'~';const e=fs.get(t);if(!e||!e.dir)return `bash: cd: ${t}: No such file or directory`;fs.cwd=e.path;return ''}
  if(c==='ls'){let long=false,all=false,dflag=false;const paths=[];for(const x of a.slice(1)){if(x.startsWith('-')){if(x.includes('l'))long=true;if(x.includes('a'))all=true;if(x.includes('d'))dflag=true}else paths.push(x)}
    if(!paths.length)paths.push('.');const out=[];
    for(const p of paths){const e=fs.get(p);if(!e){out.push(`ls: cannot access '${p}': No such file or directory`);continue}
      let list;if(e.dir&&!dflag){list=lsNames(fs,e.path,all);if(paths.length>1)out.push(p+':')
        if(long){out.push(`total ${list.length*4}`);if(all){out.push(fmtLs(Object.assign({},e,{dir:true}),'.'));out.push(fmtLs(Object.assign({},e,{dir:true,owner:'root',group:'root'}),'..'))}list.forEach(x=>out.push(fmtLs(x,fs.name(x))))}else out.push(list.map(x=>fs.name(x)).join('  '))}
      else out.push(long?fmtLs(e,p):p)}
    return out.join('\n')}
  if(c==='cat'){return a.slice(1).filter(x=>!x.startsWith('-')).map(f=>{const e=fs.get(f);return !e?`cat: ${f}: No such file or directory`:e.dir?`cat: ${f}: Is a directory`:e.content}).join('\n')}
  if(c==='head'||c==='tail'||c==='wc'){const f=a.slice(1).filter((x,i,arr)=>!x.startsWith('-')&&!/^\d+$/.test(x));if(!f.length)return '';const e=fs.get(f[0]);if(!e)return `${c}: ${f[0]}: No such file or directory`;
    const flags=a.filter(x=>x.startsWith('-')||/^\d+$/.test(x)).join(' ');const t=linuxFilters(c+' '+flags,e.content);return c==='wc'?t+' '+f[0]:t}
  if(c==='grep'){let opt='';const rest=[];for(const x of a.slice(1)){if(/^-[a-zA-Z]+$/.test(x))opt+=x.slice(1);else rest.push(x)}
    const pat=rest.shift();if(pat===undefined)return 'Usage: grep [OPTION]... PATTERN [FILE]...';
    let rx;try{rx=new RegExp(pat,opt.includes('i')?'i':'')}catch(e){return 'grep: Invalid regular expression'}
    const files=[];const addFile=e=>{if(e.dir){if(opt.includes('r'))fs.children(e.path).forEach(addFile)}else files.push(e)};
    for(const p of (rest.length?rest:(opt.includes('r')?['.']:[]))){const e=fs.get(p);if(!e)return `grep: ${p}: No such file or directory`;addFile(e)}
    if(!files.length)return '';const multi=files.length>1||opt.includes('r');const out=[];
    for(const e of files){const rel=e.path.startsWith(fs.cwd+'/')?e.path.slice(fs.cwd.length+1):e.path;const hits=e.content.split('\n').map((l,i)=>[l,i+1]).filter(([l])=>rx.test(l)!==opt.includes('v'));
      if(opt.includes('l')){if(hits.length)out.push(rel)}else if(opt.includes('c'))out.push((multi?rel+':':'')+hits.length);else for(const[l,i]of hits)out.push((multi?rel+':':'')+(opt.includes('n')?i+':':'')+l)}
    return out.join('\n')}
  if(c==='chmod'){const spec=a[1];const e=fs.get(a[2]||'');if(!spec||!a[2])return 'chmod: missing operand';if(!e)return `chmod: cannot access '${a[2]}': No such file or directory`;return applyChmod(e,spec)?'':`chmod: invalid mode: '${spec}'`}
  if(c==='help')return L.help||'';
  return `bash: ${c}: command not found`}

/* ---------- Windows shell with simple objects ---------- */
function objText(v){if(typeof v==='string')return v;if(!v.rows.length)return '';const cols=v.cols;
  const w=cols.map(c=>Math.max(c.length,...v.rows.map(r=>String(r[c]).length)));
  return [cols.map((c,i)=>padr(c,w[i])).join('  ').trimEnd(),cols.map((c,i)=>'-'.repeat(c.length).padEnd(w[i])).join('  ').trimEnd(),...v.rows.map(r=>cols.map((c,i)=>padr(r[c],w[i])).join('  ').trimEnd())].join('\n')}
function stageWin(v,seg){const a=tokenize(seg);const c=(a[0]||'').toLowerCase();
  if(typeof v!=='string'){
    if(c==='where-object'||c==='?'||c==='where'){
      let m=seg.match(/\$_\.(\w+)\s+-(eq|ne|like|match|gt|lt|ge|le|contains)\s+['"]?([^'"}]*?)['"]?\s*\}?\s*$/i)||seg.match(/^\S+\s+(\w+)\s+-(eq|ne|like|match|gt|lt|ge|le|contains)\s+['"]?(\S+?)['"]?$/i);
      if(!m)return 'Where-Object: unsupported expression. Try: Where-Object { $_.Status -eq "Running" }';
      const[,p,op,val]=m;const col=v.cols.find(x=>x.toLowerCase()===p.toLowerCase());if(!col)return `Where-Object: property '${p}' not found. Columns: ${v.cols.join(', ')}`;
      const test=r=>{const x=r[col];const n=!isNaN(+x)&&!isNaN(+val);switch(op.toLowerCase()){case'eq':return String(x).toLowerCase()===val.toLowerCase();case'ne':return String(x).toLowerCase()!==val.toLowerCase();case'like':return new RegExp('^'+val.replace(/[.+?^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'.*')+'$','i').test(String(x));case'match':return new RegExp(val,'i').test(String(x));case'contains':return String(x).toLowerCase().includes(val.toLowerCase());case'gt':return n?+x>+val:String(x)>val;case'lt':return n?+x<+val:String(x)<val;case'ge':return +x>=+val;case'le':return +x<=+val}};
      return{rows:v.rows.filter(test),cols:v.cols}}
    if(c==='sort-object'||c==='sort'){const pi=a.findIndex((x,i)=>i>0&&!x.startsWith('-'));const col=v.cols.find(x=>pi>0&&x.toLowerCase()===a[pi].toLowerCase())||v.cols[0];const desc=a.some(x=>/^-desc/i.test(x));
      const rows=v.rows.slice().sort((x,y)=>{const p=+x[col],q=+y[col];return (isNaN(p)||isNaN(q)?String(x[col]).localeCompare(String(y[col])):p-q)*(desc?-1:1)});return{rows,cols:v.cols}}
    if(c==='select-object'||c==='select'){let rows=v.rows,cols=v.cols;const fi=a.findIndex(x=>/^-first$/i.test(x)),li=a.findIndex(x=>/^-last$/i.test(x));
      const props=a.slice(1).filter((x,i,arr)=>!x.startsWith('-')&&!/^\d+$/.test(x)).join(',').split(',').filter(Boolean);
      if(props.length){const cc=props.map(p=>v.cols.find(x=>x.toLowerCase()===p.toLowerCase())).filter(Boolean);if(cc.length)cols=cc}
      if(fi>0)rows=rows.slice(0,+a[fi+1]);if(li>0)rows=rows.slice(-a[li+1]);return{rows,cols}}
    if(c==='measure-object'||c==='measure')return `\nCount    : ${v.rows.length}\nAverage  :\nSum      :\nMaximum  :\nMinimum  :\nProperty :`;
    if(c==='format-table'||c==='ft'||c==='format-list'||c==='fl'){if(c==='format-list'||c==='fl')return v.rows.map(r=>v.cols.map(k=>padr(k,14)+': '+r[k]).join('\n')).join('\n\n');return v}
    return stageWin(objText(v),seg)}
  const lines=v===''?[]:v.split('\n');
  if(c==='select-string'||c==='sls'){let pat=null;for(let i=1;i<a.length;i++){if(/^-pattern$/i.test(a[i]))pat=a[++i];else if(/^-path$/i.test(a[i]))i++;else if(!a[i].startsWith('-')&&pat===null)pat=a[i]}let rx;try{rx=new RegExp(pat,'i')}catch(e){rx=/$^/}return lines.filter(l=>rx.test(l)).join('\n')}
  if(c==='measure-object'||c==='measure'){if(a.some(x=>/^-line$/i.test(x)))return `\nLines Words Characters Property\n----- ----- ---------- --------\n${pad(lines.length,5)}\n`;return `\nCount    : ${lines.filter(l=>l.trim()).length}`}
  if(c==='select-object'||c==='select'){const fi=a.findIndex(x=>/^-first$/i.test(x));if(fi>0)return lines.slice(0,+a[fi+1]).join('\n');const li=a.findIndex(x=>/^-last$/i.test(x));if(li>0)return lines.slice(-a[li+1]).join('\n');return v}
  if(c==='sort-object'||c==='sort')return lines.slice().sort().join('\n');
  return `${a[0]}: not recognized in pipeline (try Select-String, Measure-Object, Select-Object -First N, Where-Object, Sort-Object)`}
function baseWin(L,a,raw){const fs=L.fs;const c=a[0].toLowerCase();
  if(c==='cls'||c==='clear')return '';
  if(c==='pwd'||c==='get-location')return `\nPath\n----\n${fs.cwd.replace(/\//g,'\\').replace(/^\\/,'')}\n`.replace('C:','C:');
  if(c==='cd'||c==='set-location'||c==='chdir'){const t=a[1];if(!t)return '';const e=fs.get(t);if(!e||!e.dir)return `cd : Cannot find path '${t}' because it does not exist.`;fs.cwd=e.path;return ''}
  if(c==='dir'||c==='ls'||c==='get-childitem'){const t=a.slice(1).find(x=>!x.startsWith('-'))||'.';const e=fs.get(t);if(!e)return `Get-ChildItem : Cannot find path '${t}' because it does not exist.`;if(!e.dir)return fs.name(e);
    const list=fs.children(e.path);return {rows:list.map(x=>({Mode:x.dir?'d-----':'-a----',LastWriteTime:x.mtime||'11/30/2026 9:12 AM',Length:x.dir?'':(x.size!=null?x.size:x.content.length),Name:fs.name(x)})),cols:['Mode','LastWriteTime','Length','Name']}}
  if(c==='type'||c==='cat'||c==='get-content'||c==='gc'){const t=a.slice(1).find(x=>!x.startsWith('-'));const e=t&&fs.get(t);return !e?`Get-Content : Cannot find path '${t}' because it does not exist.`:e.content}
  if(c==='help')return L.help||'';
  return `${a[0]} : The term '${a[0]}' is not recognized as the name of a cmdlet, function, script file, or operable program.`}
function runLine(L,line){line=line.trim();if(!line)return '';if(L.run)return L.run(line);
  const segs=splitPipes(line);
  if(L.os==='win'){let v=L.exec(tokenize(segs[0]),L,segs[0]);if(v===null||v===undefined)v=baseWin(L,tokenize(segs[0]),segs[0]);
    for(const s of segs.slice(1))v=stageWin(v,s);return objText(v)}
  const a0=tokenize(segs[0]);let out=null;if(a0[0]==='awk'&&a0.length>2){const fe=L.fs.get(a0[a0.length-1]);out=fe&&!fe.dir?awkRun(a0.slice(0,-1),fe.content):`awk: cannot open ${a0[a0.length-1]} (No such file or directory)`}if(out===null)out=L.exec?L.exec(a0,L):null;if(out===null||out===undefined)out=baseLinux(L,a0);
  if(typeof out!=='string')out=String(out);
  for(const s of segs.slice(1)){const f=tokenize(s)[0];if(f==='awk')out=awkRun(tokenize(s),out);else if(f==='uniq'&&/-c/.test(s)){const m=[];for(const l of out.split('\n')){if(m.length&&m[m.length-1][0]===l)m[m.length-1][1]++;else m.push([l,1])}out=m.map(([l,n])=>`${pad(n,7)} ${l}`).join('\n')}else if(f==='sort'&&/-n/.test(s)){const rev=/-r/.test(s);out=out.split('\n').sort((x,y)=>(parseFloat(x)-parseFloat(y))*(rev?-1:1)).join('\n')}else out=linuxFilters(s,out)}
  return out}
