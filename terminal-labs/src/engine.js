/* ---------- utilities ---------- */
function mulberry32(a){return function(){a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296}}
function mkR(seed){const r=mulberry32(seed);return{
  f:r,int:(a,b)=>a+Math.floor(r()*(b-a+1)),pick:a=>a[Math.floor(r()*a.length)],
  shuffle:a=>{a=a.slice();for(let i=a.length-1;i>0;i--){const j=Math.floor(r()*(i+1));[a[i],a[j]]=[a[j],a[i]]}return a},
  hex:n=>{let s='';for(let i=0;i<n;i++)s+='0123456789abcdef'[Math.floor(r()*16)];return s}}}
const pad=(s,n,c=' ')=>String(s).padStart(n,c);
const padr=(s,n)=>String(s).padEnd(n);
const norm=s=>String(s).trim().replace(/^["']|["']$/g,'').replace(/\s+/g,' ').toLowerCase();

/* ---------- hashes (sync, ASCII input) ---------- */
function utf8(s){return Array.from(new TextEncoder().encode(s))}
function sha256(str){
  const primes=[];for(let n=2;primes.length<64;n++){if(primes.every(p=>n%p))primes.push(n)}
  const K=primes.map(p=>Math.floor((Math.cbrt(p)%1)*2**32)>>>0);
  let H=primes.slice(0,8).map(p=>Math.floor((Math.sqrt(p)%1)*2**32)>>>0);
  const b=utf8(str),l=b.length*8;b.push(0x80);while(b.length%64!==56)b.push(0);
  const hi=Math.floor(l/2**32),lo=l>>>0;for(const v of [hi,lo])for(let i=3;i>=0;i--)b.push((v>>>(i*8))&255);
  const rr=(x,n)=>(x>>>n)|(x<<(32-n));
  for(let o=0;o<b.length;o+=64){const w=new Array(64);
    for(let i=0;i<16;i++)w[i]=(b[o+4*i]<<24|b[o+4*i+1]<<16|b[o+4*i+2]<<8|b[o+4*i+3])>>>0;
    for(let i=16;i<64;i++){const s0=rr(w[i-15],7)^rr(w[i-15],18)^(w[i-15]>>>3),s1=rr(w[i-2],17)^rr(w[i-2],19)^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0}
    let[a,bb,c,d,e,f,g,h]=H;
    for(let i=0;i<64;i++){const S1=rr(e,6)^rr(e,11)^rr(e,25),ch=(e&f)^(~e&g),t1=(h+S1+ch+K[i]+w[i])>>>0,S0=rr(a,2)^rr(a,13)^rr(a,22),mj=(a&bb)^(a&c)^(bb&c),t2=(S0+mj)>>>0;
      h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=bb;bb=a;a=(t1+t2)>>>0}
    H=[a,bb,c,d,e,f,g,h].map((v,i)=>(H[i]+v)>>>0)}
  return H.map(v=>pad(v.toString(16),8,'0')).join('')}
function md5(str){
  const s=[7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
  const K=Array.from({length:64},(_,i)=>Math.floor(Math.abs(Math.sin(i+1))*2**32)>>>0);
  let a0=0x67452301,b0=0xefcdab89,c0=0x98badcfe,d0=0x10325476;
  const b=utf8(str),l=b.length*8;b.push(0x80);while(b.length%64!==56)b.push(0);
  for(const v of [l>>>0,Math.floor(l/2**32)])for(let i=0;i<4;i++)b.push((v>>>(i*8))&255);
  for(let o=0;o<b.length;o+=64){const M=[];for(let i=0;i<16;i++)M[i]=(b[o+4*i]|b[o+4*i+1]<<8|b[o+4*i+2]<<16|b[o+4*i+3]<<24)>>>0;
    let A=a0,B=b0,C=c0,D=d0;
    for(let i=0;i<64;i++){let F,g;
      if(i<16){F=(B&C)|(~B&D);g=i}else if(i<32){F=(D&B)|(~D&C);g=(5*i+1)%16}else if(i<48){F=B^C^D;g=(3*i+5)%16}else{F=C^(B|~D);g=(7*i)%16}
      F=(F+A+K[i]+M[g])>>>0;A=D;D=C;C=B;B=(B+((F<<s[i])|(F>>>(32-s[i]))))>>>0}
    a0=(a0+A)>>>0;b0=(b0+B)>>>0;c0=(c0+C)>>>0;d0=(d0+D)>>>0}
  return [a0,b0,c0,d0].map(v=>{let h='';for(let i=0;i<4;i++)h+=pad(((v>>>(i*8))&255).toString(16),2,'0');return h}).join('')}

/* ---------- virtual filesystem ---------- */
class FS{
  constructor(home,ci){this.f={};this.cwd=home;this.home=home;this.ci=!!ci}
  key(p){return this.ci?p.toLowerCase():p}
  norm(p){p=String(p).replace(/\\/g,'/');
    if(p.startsWith('~'))p=this.home+p.slice(1);
    if(!/^(\/|[A-Za-z]:)/.test(p))p=this.cwd+'/'+p;
    const drive=/^[A-Za-z]:/.test(p)?p.slice(0,2):'';const st=[];
    for(const x of p.slice(drive.length).split('/')){if(!x||x==='.')continue;if(x==='..'){st.pop();continue}st.push(x)}
    return drive+'/'+st.join('/')}
  add(path,o={}){path=this.norm(path);this.f[this.key(path)]=Object.assign({path,dir:false,content:'',mode:0o644,owner:'student',group:'student',mtime:'Nov 30 09:12'},o);
    const parent=path.replace(/\/[^\/]*$/,'')||'/';if(parent!==path&&parent!==''&&parent!==this.f[this.key(parent)]?.path&&!this.f[this.key(parent)]&&!/^[A-Za-z]:$/.test(parent))this.add(parent,{dir:true,mode:0o755})}
  get(p){return this.f[this.key(this.norm(p))]}
  children(dir){dir=this.norm(dir);const k=this.key(dir);const out=[];
    for(const e of Object.values(this.f)){const pp=this.key(e.path);if(pp===k)continue;const par=pp.replace(/\/[^\/]*$/,'')||'/';if(par===k||(k==='/'&&par===''))out.push(e)}
    return out.sort((a,b)=>a.path.toLowerCase().localeCompare(b.path.toLowerCase()))}
  name(e){return e.path.split('/').pop()}
}
function modeStr(e){const m=e.mode;const t=e.dir?'d':'-';const ch=(b,r,w,x,sp,sc)=>(m&r?'r':'-')+(m&w?'w':'-')+(sp?(m&x?sc:sc.toUpperCase()):(m&x?'x':'-'));
  return t+ch(0,0o400,0o200,0o100,m&0o4000,'s')+ch(0,0o40,0o20,0o10,m&0o2000,'s')+ch(0,0o4,0o2,0o1,m&0o1000,'t')}
function fmtLs(e,name){return `${modeStr(e)} ${pad(e.dir?2:1,2)} ${padr(e.owner,8)} ${padr(e.group,8)} ${pad(e.dir?4096:(e.size!=null?e.size:e.content.length),6)} ${e.mtime} ${name}`}

/* ---------- shared shell pieces ---------- */
function tokenize(line){const out=[];const re=/"([^"]*)"|'([^']*)'|(\S+)/g;let m;while((m=re.exec(line))){out.push(m[1]!==undefined?m[1]:m[2]!==undefined?m[2]:m[3])}return out}
function splitPipes(line){const parts=[];let cur='',q=null;for(const ch of line){if(q){cur+=ch;if(ch===q)q=null}else if(ch==='"'||ch==="'"){q=ch;cur+=ch}else if(ch==='|'){parts.push(cur);cur=''}else cur+=ch}parts.push(cur);return parts.map(s=>s.trim())}
function linuxFilters(seg,text){const a=tokenize(seg);const c=a[0];const lines=text===''?[]:text.split('\n');
  if(c==='wc'){if(a.includes('-l'))return String(lines.length);return `${lines.length} ${text.split(/\s+/).filter(Boolean).length} ${text.length}`}
  if(c==='grep'){let inv=false,ic=false,cnt=false,pat=null;for(const x of a.slice(1)){if(x==='-v')inv=true;else if(x==='-i')ic=true;else if(x==='-c')cnt=true;else if(x==='-ic'||x==='-ci'){ic=true;cnt=true}else pat=x}
    let rx;try{rx=new RegExp(pat,ic?'i':'')}catch(e){rx=new RegExp(pat.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),ic?'i':'')}
    const r=lines.filter(l=>rx.test(l)!==inv);return cnt?String(r.length):r.join('\n')}
  if(c==='head'){let n=10;const i=a.indexOf('-n');if(i>0)n=+a[i+1];else if(a[1]&&/^-\d+$/.test(a[1]))n=-a[1];return lines.slice(0,n).join('\n')}
  if(c==='tail'){let n=10;const i=a.indexOf('-n');if(i>0)n=+a[i+1];else if(a[1]&&/^-\d+$/.test(a[1]))n=-a[1];return lines.slice(-n).join('\n')}
  if(c==='sort'){const s=lines.slice().sort();return(a.includes('-r')?s.reverse():s).join('\n')}
  if(c==='uniq'){const o=[];for(const l of lines)if(o[o.length-1]!==l)o.push(l);return o.join('\n')}
  if(c==='cut'){const d=a.indexOf('-d'),f=a.indexOf('-f');const del=d>0?a[d+1]:'\t',fi=f>0?+a[f+1]:1;return lines.map(l=>l.split(del)[fi-1]||'').join('\n')}
  return `${c}: command not found in pipe (supported: wc, grep, head, tail, sort, uniq, cut)`}
function winFilters(seg,text){const lines=text===''?[]:text.split('\n');const a=tokenize(seg);const c=(a[0]||'').toLowerCase();
  if(c==='select-string'){let pat=null;for(let i=1;i<a.length;i++){if(/^-pattern$/i.test(a[i]))pat=a[++i];else if(!a[i].startsWith('-')&&pat===null)pat=a[i]}
    let rx;try{rx=new RegExp(pat,'i')}catch(e){rx=/$^/}return lines.filter(l=>rx.test(l)).join('\n')}
  if(c==='measure-object'){return `\nCount    : ${lines.filter(l=>l.trim()!=='').length}\nAverage  :\nSum      :\nMaximum  :\nMinimum  :\nProperty :`}
  if(c==='select-object'){const i=a.findIndex(x=>/^-first$/i.test(x));if(i>0)return lines.slice(0,+a[i+1]).join('\n');const j=a.findIndex(x=>/^-last$/i.test(x));if(j>0)return lines.slice(-a[j+1]).join('\n');return text}
  if(c==='sort-object'){return lines.slice().sort().join('\n')}
  if(c==='where-object'){const m=seg.match(/\$_\.(\w+)\s+-(eq|ne|like|match)\s+['"]?([^'"}]+)['"]?\s*}?$/i)||seg.match(/where-object\s+(\w+)\s+-(eq|ne|like|match)\s+['"]?(\S+?)['"]?$/i);
    if(!m)return 'Where-Object: unsupported expression. Try: Where-Object { $_.Status -eq "Running" }';
    return text}
  return `${a[0]}: term not recognized in pipe (try Select-String, Measure-Object, Select-Object -First N)`}
