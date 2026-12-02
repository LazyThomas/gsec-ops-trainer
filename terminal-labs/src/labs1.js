/* ---------- BPF-style filter used by tcpdump and snort ---------- */
function parseBpf(expr){
  const t=expr.replace(/\(/g,' ( ').replace(/\)/g,' ) ').split(/\s+/).filter(Boolean);let i=0;
  const isNum=x=>/^\d+$/.test(x);
  function prim(){const x=t[i];
    if(x==='('){i++;const e=or();i++;return e}
    if(x==='not'||x==='!'){i++;const e=prim();return p=>!e(p)}
    if(x==='tcp'||x==='udp'||x==='icmp'){i++;return p=>p.proto===x}
    let dir='any';if(x==='src'||x==='dst'){dir=x;i++}
    let kind=null;if(t[i]==='host'||t[i]==='port'){kind=t[i];i++}
    const v=t[i++];if(v===undefined)throw new Error('syntax error in filter expression');
    if(kind===null)kind=isNum(v)?'port':'host';
    if(kind==='port'){const n=+v;return p=>dir==='src'?p.sport===n:dir==='dst'?p.dport===n:(p.sport===n||p.dport===n)}
    return p=>dir==='src'?p.src===v:dir==='dst'?p.dst===v:(p.src===v||p.dst===v)}
  function and(){let e=prim();while(t[i]==='and'||t[i]==='&&'){i++;const f=prim(),g=e;e=p=>g(p)&&f(p)}return e}
  function or(){let e=and();while(t[i]==='or'||t[i]==='||'){i++;const f=and(),g=e;e=p=>g(p)||f(p)}return e}
  const e=or();if(i<t.length)throw new Error('syntax error in filter expression');return e}

const PHRASES=['backup job finished ok','user admin logged in','sync token refresh','firmware v2.4 ready','status green all nodes','config push complete','heartbeat node seven','rotate keys at midnight','invoice export done','queue drained cleanly'];
const SERVICES={22:'ssh',53:'domain',80:'http',443:'https',8080:'http-alt',25:'smtp',3389:'ms-wbt-server'};
const hexdump=(bytes)=>{let o=[];for(let i=0;i<bytes.length;i+=16){const ch=bytes.slice(i,i+16);let h='';for(let j=0;j<16;j+=2){if(j<ch.length)h+=pad(ch[j].toString(16),2,'0')+(j+1<ch.length?pad(ch[j+1].toString(16),2,'0'):'  ')+' ';else h+='     '}
  o.push(`\t0x${pad(i.toString(16),4,'0')}:  ${h} ${ch.map(c=>c>=32&&c<127?String.fromCharCode(c):'.').join('')}`)}return o.join('\n')};

/* ---------- LAB 1: tcpdump ---------- */
function lab_tcpdump(r){
  const fs=new FS('/home/student');
  const names={};const server=`10.20.${r.int(1,9)}.${r.int(10,60)}`,srv2=`10.20.${r.int(1,9)}.${r.int(61,120)}`,dns=`10.20.0.${r.int(2,9)}`;
  names[server]='web01.corp.lan';names[srv2]='files01.corp.lan';names[dns]='dns01.corp.lan';
  const c1=`192.168.5.${r.int(20,60)}`,c2=`192.168.5.${r.int(61,120)}`;
  const ep=()=>r.int(49300,64900);
  const p1=ep(),p2=ep(),p3=ep(),p4=ep();
  const secret=r.pick(PHRASES);const web='GET /health HTTP/1.1';
  const P=[
   {proto:'tcp',src:c1,sport:p1,dst:server,dport:443,flags:'S',payload:''},
   {proto:'tcp',src:server,sport:443,dst:c1,dport:p1,flags:'S.',payload:''},
   {proto:'tcp',src:c1,sport:p1,dst:server,dport:443,flags:'.',payload:''},
   {proto:'udp',src:c2,sport:p2,dst:dns,dport:53,flags:'',payload:'updates.example.net'},
   {proto:'tcp',src:c2,sport:p3,dst:srv2,dport:8080,flags:'P.',payload:secret},
   {proto:'tcp',src:c1,sport:p4,dst:server,dport:80,flags:'P.',payload:web},
   {proto:'icmp',src:c2,sport:0,dst:server,dport:0,flags:'',payload:''},
   {proto:'tcp',src:c2,sport:ep(),dst:server,dport:443,flags:'S',payload:''},
   {proto:'tcp',src:c1,sport:p1,dst:server,dport:443,flags:'F.',payload:''},
   {proto:'tcp',src:c2,sport:ep(),dst:srv2,dport:22,flags:'S',payload:''}];
  const order=r.shuffle(P.map((_,i)=>i));P.splice(0,P.length,...order.map(i=>P[i]));
  // keep handshake order natural for SYN/SYN-ACK
  P.forEach((p,i)=>{p.t=`09:14:${pad(12+Math.floor(i/3),2,'0')}.${pad(r.int(1000,999999),6,'0')}`;p.seq=r.int(1000,900000);p.len=p.payload.length});
  fs.add('/home/student/pcaps',{dir:true,mode:0o755});
  fs.add('/home/student/pcaps/office.pcap',{content:'[binary pcap data]',size:P.length*96+24});
  fs.add('/home/student/notes.txt',{content:'Lab notes: capture taken from the office switch mirror port.'});
  const flagsName=f=>`[${f||'none'}]`;
  function line(p,num){const nm=(ip)=>num?ip:(names[ip]||ip);const pt=(n)=>num?n:(SERVICES[n]||n);
    if(p.proto==='tcp')return `${p.t} IP ${nm(p.src)}.${pt(p.sport)} > ${nm(p.dst)}.${pt(p.dport)}: Flags ${flagsName(p.flags)}, seq ${p.seq}, win 64240, length ${p.len}`;
    if(p.proto==='udp')return `${p.t} IP ${nm(p.src)}.${pt(p.sport)} > ${nm(p.dst)}.${pt(p.dport)}: UDP, length ${p.len}`;
    return `${p.t} IP ${nm(p.src)} > ${nm(p.dst)}: ICMP echo request, id 7, seq 1, length 64`}
  function bytes(p){const hlen=p.proto==='tcp'?40:p.proto==='udp'?28:28;const h=[];let x=p.seq||17;for(let i=0;i<hlen;i++){x=(x*1103515245+12345)&0x7fffffff;h.push(i===0?0x45:i===9?(p.proto==='tcp'?6:p.proto==='udp'?17:1):(x>>16)&255)}
    return h.concat(utf8(p.payload))}
  return{fs,home:'/home/student',prompt:()=>`student@lab:${fs.cwd.replace('/home/student','~')}$ `,
   exec(a,state){const c=a[0];
    if(c==='tcpdump'){let file=null,num=false,X=false,filt=[];
      for(let i=1;i<a.length;i++){const x=a[i];
        if(x==='-r'){file=a[++i]}
        else if(/^-[nXAe]+r$/.test(x)){file=a[++i];if(x.includes('n'))num=true;if(x.includes('X'))X=true}
        else if(/^-r[nX]+$/.test(x)){file=a[++i]}
        else if(x==='-n'||x==='-nn')num=true;
        else if(x==='-X')X=true;
        else if(x.startsWith('-'))continue;
        else filt.push(x)}
      if(!file)return 'tcpdump: listening on eth0, link-type EN10MB\ntcpdump: eth0: You don\'t have permission to capture on that device\n(hint: read the saved capture with -r)';
      const e=fs.get(file);if(!e||e.dir)return `tcpdump: ${file}: No such file or directory`;
      if(!/office\.pcap$/.test(e.path))return `tcpdump: ${file}: truncated dump file`;
      let pred=()=>true;if(filt.length){try{pred=parseBpf(filt.join(' '))}catch(err){return `tcpdump: ${err.message}`}}
      const out=['reading from file '+file+', link-type EN10MB (Ethernet)'];
      for(const p of P){if(!pred(p))continue;out.push(line(p,num));if(X)out.push(hexdump(bytes(p)))}
      return out.join('\n')}
    return null},
   help:'tcpdump -r FILE [-n] [-X] [FILTER]   e.g. tcpdump -nr pcaps/office.pcap \'port 443\'\nAlso: ls, cat, cd, grep, wc, head, tail (pipes work).',
   tasks:[
    {q:`Read pcaps/office.pcap with numeric output. What is the source port of the first packet from ${c1} that has only the SYN flag?`,answers:[String(p1)],walk:["tcpdump -nr pcaps/office.pcap 'src host "+c1+"'"],explain:'-n keeps ports numeric; the first line with Flags [S] from that host shows the ephemeral source port to the left of the > sign.'},
    {q:'Which ASCII string is in the packet sent to destination port 8080? Use the hex and ASCII output.',answers:[secret],walk:["tcpdump -nr pcaps/office.pcap -X 'dst port 8080'"],explain:'-X prints hex plus ASCII. The ASCII column on the right holds the string; the first 40 bytes are IP and TCP headers.'},
    {q:'How many packets in the capture go to or come from port 443? Use a filter and count lines.',answers:[String(P.filter(p=>p.sport===443||p.dport===443).length)],walk:["tcpdump -nr pcaps/office.pcap 'port 443' | grep -c IP"],explain:"A BPF filter of port 443 matches either direction. grep -c IP counts packet lines and skips the 'reading from file' header."}
   ]}}

/* ---------- LAB 2: hashing ---------- */
function lab_hash(r){
  const fs=new FS('/home/student');
  const files={'invoice.pdf':`INVOICE ${r.int(1000,9999)} total ${r.int(200,900)}.00 net30`,'report.docx':`QUARTERLY REPORT ${r.int(1,4)} draft ${r.hex(12)}`,'setup.exe':`MZ-setup-${r.hex(16)}-installer`,'policy.txt':`Policy rev ${r.int(1,9)}.${r.int(0,9)} ${r.hex(8)}`};
  const names=Object.keys(files);const bad=r.pick(names);const good={};names.forEach(n=>good[n]=sha256(files[n]));
  const orig=files[bad];files[bad]=orig+' ';
  for(const n of names)fs.add('/home/student/downloads/'+n,{content:files[n]});
  const lines=names.map(n=>`${good[n]}  ${n}`).join('\n');
  fs.add('/home/student/downloads/SHA256SUMS',{content:lines});
  const target=r.pick(names.filter(n=>n!==bad));
  const hashFn=(c)=>c==='md5sum'?md5:sha256;
  return{fs,prompt:()=>`student@lab:${fs.cwd.replace('/home/student','~')}$ `,
   exec(a){const c=a[0];
    if(c==='sha256sum'||c==='md5sum'){
      if(a[1]==='-c'){const e=fs.get(a[2]);if(!e||e.dir)return `${c}: ${a[2]}: No such file or directory`;
        const dir=e.path.replace(/\/[^\/]*$/,'');let bad=0;
        const res=e.content.split('\n').map(l=>{const m=l.match(/^(\S+)\s+(.+)$/);if(!m)return null;const f=fs.get(dir+'/'+m[2]);if(!f){bad++;return `${m[2]}: FAILED open or read`}const ok=hashFn(c)(f.content)===m[1];if(!ok)bad++;return `${m[2]}: ${ok?'OK':'FAILED'}`}).filter(Boolean);
        if(bad)res.push(`${c}: WARNING: ${bad} computed checksum${bad>1?'s':''} did NOT match`);return res.join('\n')}
      const fl=a.slice(1).filter(x=>!x.startsWith('-'));if(!fl.length)return '';
      return fl.map(f=>{const e=fs.get(f);if(!e||e.dir)return `${c}: ${f}: No such file or directory`;return `${hashFn(c)(e.content)}  ${f}`}).join('\n')}
    return null},
   help:'sha256sum FILE...   md5sum FILE...   sha256sum -c SHA256SUMS\nAlso: ls, cat, cd, grep, wc, head, tail.',
   tasks:[
    {q:`What are the last six characters of the SHA-256 hash of downloads/${target}?`,answers:[sha256(files[target]).slice(-6)],walk:[`sha256sum downloads/${target}`],explain:'sha256sum prints the 64-character hash first. Count six characters back from the end of that hex string.'},
    {q:'Using the checksum list in the downloads folder, which file fails the integrity check?',answers:[bad],walk:['cd downloads','sha256sum -c SHA256SUMS'],explain:'-c recomputes each hash and compares it with the list. FAILED marks the file whose bytes changed.'},
    {q:`What are the first eight characters of the MD5 hash of downloads/${target}?`,answers:[md5(files[target]).slice(0,8)],walk:[`md5sum downloads/${target}`],explain:'md5sum output is 32 hex characters. Take the first eight.'}
   ]}}

/* ---------- LAB 3: gpg ---------- */
function lab_gpg(r){
  const fs=new FS('/home/student');
  const people=r.shuffle([['Maya Ortiz','maya@corp.lan'],['Devon Reyes','devon@corp.lan'],['Priya Nair','priya@corp.lan'],['Sam Whitfield','sam@corp.lan']]).slice(0,3);
  const keys=people.map((p,i)=>({name:p[0],mail:p[1],fpr:r.hex(40).toUpperCase(),created:`2025-0${r.int(1,9)}-${pad(r.int(10,28),2,'0')}`,exp:i===1?`2026-0${r.int(1,5)}-${pad(r.int(10,28),2,'0')}`:`2028-0${r.int(1,9)}-${pad(r.int(10,28),2,'0')}`}));
  keys[1].expired=true;const me=keys[0];
  fs.add('/home/student/notes.txt',{content:'Q4 vendor payment schedule: confidential.'});
  const state={encrypted:[]};
  function listKeys(fpr){return keys.map(k=>`pub   rsa3072 ${k.created} [SC] [${k.expired?'expired':'expires'}: ${k.exp}]\n      ${k.fpr}\nuid           [${k.expired?'expired':'ultimate'}] ${k.name} <${k.mail}>\nsub   rsa3072 ${k.created} [E]`).join('\n\n')}
  const out={fs,state,prompt:()=>`student@lab:${fs.cwd.replace('/home/student','~')}$ `,
   exec(a){if(a[0]!=='gpg')return null;const f=a[1];
    if(f==='--list-keys'||f==='-k'||f==='--list-public-keys')return '/home/student/.gnupg/pubring.kbx\n---------------------------------\n'+listKeys();
    if(f==='--fingerprint'){return '/home/student/.gnupg/pubring.kbx\n---------------------------------\n'+keys.map(k=>`pub   rsa3072 ${k.created} [SC]\n      ${k.fpr.match(/.{4}/g).slice(0,5).join(' ')}  ${k.fpr.match(/.{4}/g).slice(5).join(' ')}\nuid           [${k.expired?'expired':'ultimate'}] ${k.name} <${k.mail}>`).join('\n\n')}
    if(f==='--list-secret-keys'||f==='-K')return '/home/student/.gnupg/pubring.kbx\n---------------------------------\n'+`sec   rsa3072 ${me.created} [SC]\n      ${me.fpr}\nuid           [ultimate] ${me.name} <${me.mail}>`;
    if(f==='--encrypt'||f==='-e'){const ri=a.findIndex(x=>x==='-r'||x==='--recipient');const rc=a[ri+1];const file=a.filter((x,i)=>i>1&&!x.startsWith('-')&&i!==ri+1)[0];
      if(ri<0)return 'gpg: no recipient given (use -r or --recipient)';const k=keys.find(k=>k.mail===rc||k.name===rc||k.fpr.endsWith(String(rc).toUpperCase()));if(!k)return `gpg: ${rc}: skipped: No public key\ngpg: ${file}: encryption failed: No public key`;
      const e=fs.get(file);if(!e)return `gpg: can't open '${file}': No such file or directory`;
      fs.add(fs.norm(file)+'.gpg',{content:'-----BEGIN PGP MESSAGE-----\n[encrypted for '+k.mail+']\n-----END PGP MESSAGE-----',_for:k.mail,_plain:e.content});state.encrypted.push(k.mail);return `(file ${file}.gpg written)`}
    if(f==='--decrypt'||f==='-d'){const e=fs.get(a[2]);if(!e||!e._for)return `gpg: can't open '${a[2]}': No such file or directory`;
      if(e._for!==me.mail)return `gpg: encrypted with rsa3072 key, ID ${keys.find(k=>k.mail===e._for).fpr.slice(-16)}\ngpg: decryption failed: No secret key`;return `gpg: encrypted with rsa3072 key, ID ${me.fpr.slice(-16)}, created ${me.created}\n      "${me.name} <${me.mail}>"\n${e._plain}`}
    return 'gpg: invalid option "'+f+'"'},
   help:'gpg --list-keys | --fingerprint | --list-secret-keys\ngpg --encrypt --recipient EMAIL FILE      gpg --decrypt FILE.gpg\nAlso: ls, cat, cd, grep, wc.',
   tasks:[
    {q:`What are the last 8 characters (hex) of the fingerprint for ${keys[2].name}'s public key?`,answers:[keys[2].fpr.slice(-8).toLowerCase()],walk:['gpg --list-keys'],explain:'The long hex line under pub is the 40-character fingerprint. Take the last eight characters.'},
    {q:'How many public keys on this keyring are expired?',answers:['1'],walk:['gpg --list-keys'],explain:'Expired keys show [expired: date] on the pub line and [expired] on the uid line.'},
    {q:`Encrypt notes.txt for ${keys[2].mail} so that only that person can read it, then click Check my work.`,state:true,check:()=>state.encrypted.includes(keys[2].mail),walk:[`gpg --encrypt --recipient ${keys[2].mail} notes.txt`],explain:'--encrypt with --recipient uses their public key and writes notes.txt.gpg. Only their private key can decrypt it.'},
    {q:'Which user email owns the only secret (private) key in your keyring?',answers:[me.mail],walk:['gpg --list-secret-keys'],explain:'--list-secret-keys lists private keys. Your own key is the one you can decrypt with.'}
   ]};
  return out}

/* ---------- LAB 4: snort ---------- */
function lab_snort(r){
  const fs=new FS('/home/student');
  const SIG=[['SERVER-WEBAPP SQL injection attempt',2,'web-application-attack','tcp',80],['PROTOCOL-ICMP unusual ping detected',3,'misc-activity','icmp',0],['MALWARE-CNC outbound beacon pattern',1,'trojan-activity','tcp',443],['POLICY-OTHER telnet login attempt',2,'policy-violation','tcp',23],['FILE-IDENTIFY portable executable binary detected',3,'misc-activity','tcp',80],['SERVER-OTHER SMB negotiate overflow attempt',1,'attempted-admin','tcp',445]];
  const hosts=[`10.30.${r.int(1,5)}.${r.int(10,40)}`,`10.30.${r.int(6,9)}.${r.int(41,80)}`,`10.30.${r.int(1,9)}.${r.int(81,120)}`];
  const att=[`172.16.${r.int(1,9)}.${r.int(5,50)}`,`172.16.${r.int(10,19)}.${r.int(51,99)}`];
  const A=[];const n=r.int(22,30);
  for(let i=0;i<n;i++){const s=r.pick(SIG);A.push({sig:s,sid:1000001+SIG.indexOf(s),src:r.pick(att),sport:s[3]==='icmp'?0:r.int(40000,60000),dst:r.pick(hosts),dport:s[4],proto:s[3],t:`12/02-09:${pad(r.int(10,59),2,'0')}:${pad(r.int(0,59),2,'0')}.${pad(r.int(1,999999),6,'0')}`})}
  A.sort((a,b)=>a.t<b.t?-1:1);
  fs.add('/home/student/snort/snort.lua',{content:'-- snort3 config (trimmed)\nHOME_NET = "10.30.0.0/16"\nips = { rules = [[ include /home/student/snort/rules/local.rules ]] }'});
  fs.add('/home/student/snort/rules/local.rules',{content:SIG.map((s,i)=>`alert ${s[3]} any any -> $HOME_NET ${s[4]||'any'} ( msg:"${s[0]}"; classtype:${s[2]}; sid:${1000001+i}; rev:1; )`).join('\n')});
  fs.add('/home/student/snort/pcaps/incident.pcap',{content:'[binary]',size:51234});
  const fmt=(x,m)=>m==='alert_talos'?`[**] [1:${x.sid}:1] "${x.sig[0]}" [**]\n[Classification: ${x.sig[2]}] [Priority: ${x.sig[1]}]\n${x.t} ${x.src}${x.proto==='icmp'?'':':'+x.sport} -> ${x.dst}${x.proto==='icmp'?'':':'+x.dport}\n${x.proto.toUpperCase()}`:`${x.t} [**] [1:${x.sid}:1] "${x.sig[0]}" [**] [Classification: ${x.sig[2]}] [Priority: ${x.sig[1]}] {${x.proto.toUpperCase()}} ${x.src}${x.proto==='icmp'?'':':'+x.sport} -> ${x.dst}${x.proto==='icmp'?'':':'+x.dport}`;
  const dstTarget=r.pick(hosts);const cnt=A.filter(x=>x.dst===dstTarget).length;
  const pick=r.pick(SIG);const pickSid=1000001+SIG.indexOf(pick);
  return{fs,prompt:()=>`student@lab:${fs.cwd.replace('/home/student','~')}$ `,
   exec(a){if(a[0]!=='snort')return null;let conf=null,pc=null,mode=null,q=false,rules=null,bpf=null;
     for(let i=1;i<a.length;i++){const x=a[i];if(x==='-c')conf=a[++i];else if(x==='-r')pc=a[++i];else if(x==='-A')mode=a[++i];else if(x==='-q')q=true;else if(x==='-R')rules=a[++i];else if(x==='--bpf')bpf=a[++i];else if(x==='-A')mode=a[++i]}
     if(!conf)return 'FATAL: Missing configuration. Use -c snort.lua';if(!fs.get(conf))return `FATAL: can\'t open ${conf}`;
     if(!pc)return 'o")~   Snort++ 3.1.71.0\nERROR: no input source. Use -r to read a pcap.';if(!fs.get(pc))return `FATAL: can't open ${pc}: No such file or directory`;
     mode=mode||'alert_fast';let list=A;if(bpf){try{const f=parseBpf(bpf);list=A.filter(f)}catch(e){return 'FATAL: bad --bpf: '+e.message}}
     const o=[];if(!q){o.push('--------------------------------------------------\no")~   Snort++ 3.1.71.0\n--------------------------------------------------\nLoading '+conf+':\nFinished '+conf+':\nrule counts: total rules loaded: '+SIG.length)}
     if(!q)o.push(`Commencing packet processing\n++ [0] ${pc}`);
     for(const x of list)o.push(fmt(x,mode));
     if(!q)o.push(`-- [0] ${pc}\n--------------------------------------------------\nSummary Statistics\n  alerts: ${list.length}`);
     return o.join('\n')},
   help:"snort -c snort/snort.lua -r snort/pcaps/incident.pcap -A alert_fast [-q] [-R RULES] [--bpf 'dst 10.x.x.x']\nAlso pipe to wc -l, grep, head. Also: ls, cat, cd.",
   tasks:[
    {q:`How many alerts are generated for traffic destined to ${dstTarget}? (Run quiet, use a BPF filter, count the lines.)`,answers:[String(cnt)],walk:[`snort -c snort/snort.lua -q -r snort/pcaps/incident.pcap -A alert_fast -R snort/rules/local.rules --bpf 'dst ${dstTarget}' | wc -l`],explain:'-q removes banner lines so every output line is an alert. --bpf limits which packets Snort reads. wc -l counts the lines.'},
    {q:`What is the rule message text for SID ${pickSid}? (Look in the rules file.)`,answers:[pick[0]],walk:['cat snort/rules/local.rules | grep '+pickSid],explain:'msg: in each rule holds the alert text, and sid: ties it to the alert output.'},
    {q:'How many ICMP alerts are in the pcap in total?',answers:[String(A.filter(x=>x.proto==='icmp').length)],walk:["snort -c snort/snort.lua -q -r snort/pcaps/incident.pcap -A alert_fast | grep ICMP | wc -l"],explain:'alert_fast prints the protocol in braces, like {ICMP}. grep for it, then count.'}
   ]}}
