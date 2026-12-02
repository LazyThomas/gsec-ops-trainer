/* ---------- LAB 13: Wireshark via tshark ---------- */
function lab_tshark(r){
  const fs=new FS('/home/student');
  const doms=['cdn.example.net','mail.corp.lan','updates.vendor.io','login.corp.lan','telemetry.adsrv.net'];
  const weights=[3,2,5,1,2].map(n=>n+r.int(0,1));const dq=[];doms.forEach((d,i)=>{for(let k=0;k<weights[i];k++)dq.push(d)});
  const topDom=doms[weights.indexOf(Math.max(...weights))];const uniq=weights.filter(w=>w===Math.max(...weights)).length===1;
  if(!uniq)weights[doms.indexOf(topDom)]++;
  const dq2=[];doms.forEach((d,i)=>{for(let k=0;k<weights[i];k++)dq2.push(d)});
  const user=r.pick(['jlee','mortiz','svc_ftp']);const pass=r.pick(['Winter#42','blueFish9','Tr0ub4dor']);
  const c=`192.168.8.${r.int(10,60)}`,ftp=`10.8.0.${r.int(5,50)}`,web=`10.8.0.${r.int(60,99)}`,dnsS='10.8.0.2';
  const P=[];let n=1;const add=o=>P.push(Object.assign({no:n++,stream:0},o));
  const sp=()=>r.int(40000,60000);
  const s1=sp();add({proto:'tcp',src:c,dst:ftp,sport:s1,dport:21,flags:{syn:1,ack:0},info:`${s1} → 21 [SYN]`,stream:0});add({proto:'tcp',src:ftp,dst:c,sport:21,dport:s1,flags:{syn:1,ack:1},info:`21 → ${s1} [SYN, ACK]`,stream:0});
  add({proto:'ftp',src:ftp,dst:c,sport:21,dport:s1,flags:{syn:0,ack:1},info:'Response: 220 FTP ready',stream:0,data:'220 FTP ready\r\n'});add({proto:'ftp',src:c,dst:ftp,sport:s1,dport:21,flags:{syn:0,ack:1},info:`Request: USER ${user}`,stream:0,data:`USER ${user}\r\n`});
  add({proto:'ftp',src:ftp,dst:c,sport:21,dport:s1,flags:{syn:0,ack:1},info:'Response: 331 Password required',stream:0,data:'331 Password required\r\n'});add({proto:'ftp',src:c,dst:ftp,sport:s1,dport:21,flags:{syn:0,ack:1},info:`Request: PASS ${pass}`,stream:0,data:`PASS ${pass}\r\n`});
  add({proto:'ftp',src:ftp,dst:c,sport:21,dport:s1,flags:{syn:0,ack:1},info:'Response: 230 Login successful',stream:0,data:'230 Login successful\r\n'});
  for(let i=0;i<3;i++){const s=sp();add({proto:'tcp',src:c,dst:web,sport:s,dport:80,flags:{syn:1,ack:0},info:`${s} → 80 [SYN]`,stream:1+i});add({proto:'http',src:c,dst:web,sport:s,dport:80,flags:{syn:0,ack:1},info:`GET /${r.pick(['index.html','login','img/logo.png'])} HTTP/1.1`,stream:1+i,data:'GET / HTTP/1.1\r\n'})}
  dq2.forEach(d=>add({proto:'dns',src:c,dst:dnsS,sport:sp(),dport:53,flags:{syn:0,ack:0},info:`Standard query A ${d}`,stream:9,dns:d}));
  const synCount=P.filter(p=>p.flags.syn===1&&p.flags.ack===0).length;
  fs.add('/home/student/captures/mixed.pcapng',{content:'[binary]',size:P.length*80});
  const fields={'frame.number':p=>p.no,'ip.src':p=>p.src,'ip.dst':p=>p.dst,'tcp.dstport':p=>p.proto==='dns'?'':p.dport,'dns.qry.name':p=>p.dns||'','_ws.col.info':p=>p.info};
  const fpred=y=>{if(!y)return()=>true;const parts=y.split(/\s*&&\s*|\s+and\s+/i);const ps=parts.map(t=>{t=t.trim();let m;
      if((m=t.match(/^ip\.addr\s*==\s*([\d.]+)$/)))return p=>p.src===m[1]||p.dst===m[1];if((m=t.match(/^ip\.src\s*==\s*([\d.]+)$/)))return p=>p.src===m[1];if((m=t.match(/^ip\.dst\s*==\s*([\d.]+)$/)))return p=>p.dst===m[1];
      if((m=t.match(/^tcp\.port\s*==\s*(\d+)$/)))return p=>p.proto!=='dns'&&(p.sport==m[1]||p.dport==m[1]);if((m=t.match(/^tcp\.flags\.syn\s*==\s*([01])$/)))return p=>p.proto!=='dns'&&p.flags.syn==m[1];if((m=t.match(/^tcp\.flags\.ack\s*==\s*([01])$/)))return p=>p.proto!=='dns'&&p.flags.ack==m[1];
      if(t==='http')return p=>p.proto==='http';if(t==='dns')return p=>p.proto==='dns';if(t==='ftp')return p=>p.proto==='ftp';if(t==='tcp')return p=>p.proto!=='dns';if(t==='udp')return p=>p.proto==='dns';
      if((m=t.match(/^ftp\.request\.command\s*==\s*"(\w+)"$/)))return p=>p.proto==='ftp'&&p.info.startsWith('Request: '+m[1]);
      throw new Error(`Display filter: "${t}" is not supported in this lab`)});return p=>ps.every(f=>f(p))};
  return{fs,prompt:lprompt(fs),exec(a){if(a[0]!=='tshark')return null;let file=null,y=null,T=null,E=[],q=false,z=null;
     for(let i=1;i<a.length;i++){const x=a[i];if(x==='-r')file=a[++i];else if(x==='-Y'||x==='-R')y=a[++i];else if(x==='-T')T=a[++i];else if(x==='-e')E.push(a[++i]);else if(x==='-q')q=true;else if(x==='-z')z=a[++i]}
     if(!file||!fs.get(file))return `tshark: The file "${file}" doesn't exist.`;let pred;try{pred=fpred(y)}catch(e){return e.message}
     if(z&&z.startsWith('follow,tcp')){const idx=+z.split(',').pop();const ps=P.filter(p=>p.stream===idx&&p.data);if(!ps.length)return `Follow: tcp,ascii\nFilter: tcp.stream eq ${idx}\nNode 0: :0\nNode 1: :0`;return `===================================================================\nFollow: tcp,ascii\nFilter: tcp.stream eq ${idx}\n===================================================================\n`+ps.map(p=>p.data.trimEnd()).join('\n')+'\n==================================================================='}
     const list=P.filter(pred);if(T==='fields'){for(const e of E)if(!fields[e])return `tshark: Some fields aren't valid: ${e}`;return list.map(p=>E.map(e=>fields[e](p)).join('\t')).join('\n')}
     return list.map(p=>`${pad(p.no,4)} 0.${pad(p.no*1317%999999,6,'0')} ${padr(p.src,14)} → ${padr(p.dst,14)} ${padr(p.proto.toUpperCase(),5)} ${p.info}`).join('\n')},
   help:"tshark -r captures/mixed.pcapng [-Y 'display filter'] [-T fields -e ip.src -e dns.qry.name]\nFollow a stream: tshark -r FILE -q -z follow,tcp,ascii,0\nFilters: ip.addr==X, tcp.port==N, tcp.flags.syn==1 && tcp.flags.ack==0, http, dns, ftp",
   tasks:[
    {q:'How many connection attempts (SYN with no ACK) are in the capture? Use a display filter and count the lines.',answers:[String(synCount)],walk:["tshark -r captures/mixed.pcapng -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' | wc -l"],explain:'A SYN without ACK is the first packet of a TCP handshake. Counting them counts connection attempts.'},
    {q:'An FTP login crossed the wire in clear text. What password was sent? Follow TCP stream 0.',answers:[pass],walk:['tshark -r captures/mixed.pcapng -q -z follow,tcp,ascii,0'],explain:'FTP sends USER and PASS in clear text. Follow TCP Stream rebuilds the conversation.'},
    {q:'Which domain name was queried most often over DNS?',answers:[topDom],walk:["tshark -r captures/mixed.pcapng -Y dns -T fields -e dns.qry.name | sort | uniq -c | sort -n"],explain:'Extract the query names, sort, count with uniq -c, then sort numerically. The largest count is last.'},
    {q:'Which user name was used to log in to the FTP server?',answers:[user],walk:["tshark -r captures/mixed.pcapng -Y 'ftp.request.command == \"USER\"'"],explain:'The USER command carries the account name in clear text.'}
   ]}}

/* ---------- LAB 14: VPC flow logs ---------- */
function lab_vpc(r){
  const fs=new FS('/home/student');const attackers=[`198.51.100.${r.int(10,99)}`,`203.0.113.${r.int(10,99)}`];const inside=[`10.0.1.${r.int(10,60)}`,`10.0.2.${r.int(10,60)}`];
  const L=[];const main=r.pick(attackers);let rej22=0,bytes=0;const tgt=inside[0];
  for(let i=0;i<60;i++){const a=r.f()<0.45?main:r.pick([...attackers,'192.0.2.'+r.int(1,90)]);const dst=r.pick(inside);const dp=r.pick([22,22,443,80,3389,3306]);const act=(dp===22||dp===3389)&&r.f()<0.8?'REJECT':'ACCEPT';const b=r.int(100,9000);
    L.push(`2 123456789012 eni-0a1b2c ${a} ${dst} ${r.int(30000,60000)} ${dp} 6 ${r.int(1,40)} ${b} 16${r.int(10000,99999)}0 16${r.int(10000,99999)}9 ${act} OK`)}
  const rej=L.map(l=>l.split(' '));rej.forEach(x=>{if(x[12]==='REJECT'&&x[6]==='22')rej22++;if(x[12]==='ACCEPT'&&x[3]===main&&x[4]===tgt)bytes+=+x[9]});
  const cnt={};rej.filter(x=>x[12]==='REJECT').forEach(x=>cnt[x[3]]=(cnt[x[3]]||0)+1);const top=Object.keys(cnt).sort((p,q)=>cnt[q]-cnt[p])[0];const tie=Object.values(cnt).filter(v=>v===cnt[top]).length>1;
  if(tie){L.push(`2 123456789012 eni-0a1b2c ${top} ${inside[1]} 41000 22 6 5 400 1610000000 1610000009 REJECT OK`);cnt[top]++;rej22++}
  fs.add('/home/student/logs/flowlogs.txt',{content:L.join('\n')});
  fs.add('/home/student/logs/format.txt',{content:'version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status'});
  return{fs,prompt:lprompt(fs),exec(){return null},help:"cat logs/format.txt  (field positions)\ngrep, awk '{print $4}', sort, uniq -c, wc -l.\nField numbers: 4 srcaddr, 5 dstaddr, 7 dstport, 10 bytes, 13 action.",
   tasks:[
    {q:'How many REJECTed flows have destination port 22?',answers:[String(rej22)],walk:["awk '$13==\"REJECT\"' logs/flowlogs.txt | awk '$7==\"22\"' | wc -l"],explain:'Field 13 is action and field 7 is destination port. Filter on both and count.'},
    {q:'Which source IP has the most REJECTed flows overall?',answers:[top],walk:["awk '$13==\"REJECT\"' logs/flowlogs.txt | awk '{print $4}' | sort | uniq -c | sort -n"],explain:'Filter to REJECT, extract srcaddr, count each, and read the largest.'},
    {deduce:true,q:'Which field number holds the destination port? (Answer with the number.)',answers:['7'],walk:['cat logs/format.txt'],explain:'Default format: version(1) account(2) interface(3) srcaddr(4) dstaddr(5) srcport(6) dstport(7) protocol(8) packets(9) bytes(10) start(11) end(12) action(13) log-status(14).'}
   ]}}

/* ---------- LAB 15: password auditing ---------- */
function lab_passwords(r){
  const fs=new FS('/home/student');
  const words=['password','letmein','welcome1','summer2024','dragon','qwerty123','admin123','football','sunshine','monkey'];
  const users=['alice','bob','carol','dave','erin'];const cracked={};const rows=[];
  r.shuffle(users).forEach((u,i)=>{if(i<3){const w=r.pick(words);cracked[u]=w;rows.push(`${u}:${md5(w)}`)}else rows.push(`${u}:${md5('Zq'+r.hex(10)+'!')}`)});
  const ordered=users.map(u=>rows.find(x=>x.startsWith(u+':')));
  fs.add('/home/student/audit/hashes.txt',{content:ordered.join('\n')});fs.add('/home/student/audit/wordlist.txt',{content:words.join('\n')});
  fs.add('/home/student/audit/readme.txt',{content:'Hashes are raw MD5 (user:hash). Wordlist attack only.'});
  const state={cracked:[]};
  return{fs,prompt:lprompt(fs),exec(a){if(a[0]==='john'){const wl=a.find(x=>x.startsWith('--wordlist='));const file=a.filter(x=>!x.startsWith('-')&&x!=='john')[0];const fmt=a.find(x=>x.startsWith('--format='));
       if(a.includes('--show')){return state.cracked.length?state.cracked.map(c=>`${c[0]}:${c[1]}`).join('\n')+`\n\n${state.cracked.length} password hashes cracked, ${5-state.cracked.length} left`:'0 password hashes cracked, 5 left'}
       if(!wl)return 'Using default input encoding: UTF-8\nNo wordlist given. This lab needs --wordlist=audit/wordlist.txt';if(!fmt)return 'No password hashes loaded (see FAQ): add --format=raw-md5';
       const w=fs.get(wl.split('=')[1]);const f=fs.get(file);if(!w||!f)return 'john: file not found';
       const wl2=w.content.split('\n');const out=['Loaded 5 password hashes with no different salts (Raw-MD5 [MD5 128/128 AVX 4x3])'];const found=[];
       f.content.split('\n').forEach(l=>{const[u,h]=l.split(':');const hit=wl2.find(x=>md5(x)===h);if(hit)found.push([u,hit])});
       found.forEach(([u,p])=>out.push(`${padr(p,18)}(${u})`));out.push(`${found.length}g 0:00:00:00 DONE (2026-12-02 10:01) 100.0g/s`);state.cracked=found;return out.join('\n')}
     if(a[0]==='md5sum'&&a[1]==='-')return null;return null},
   help:'john --format=raw-md5 --wordlist=audit/wordlist.txt audit/hashes.txt\njohn --show --format=raw-md5 audit/hashes.txt\nAlso: cat, grep, wc, ls.',
   tasks:[
    {q:`What is ${Object.keys(cracked)[0]}'s password? (Run a wordlist attack.)`,answers:[cracked[Object.keys(cracked)[0]]],walk:['john --format=raw-md5 --wordlist=audit/wordlist.txt audit/hashes.txt'],explain:'John hashes each word and compares. A hit prints the plaintext and the user in parentheses.'},
    {q:'How many of the 5 accounts have passwords found in the wordlist? (Crack first, then use --show.)',answers:['3'],offset:0,walk:['john --format=raw-md5 --wordlist=audit/wordlist.txt audit/hashes.txt','john --show --format=raw-md5 audit/hashes.txt | grep -c ":"'],explain:'Accounts whose passwords are not in the wordlist stay uncracked; they need a bigger list, rules, or brute force.'},
    {deduce:true,q:'Name one user whose password was not found. Answer with the user name.',answers:users.filter(u=>!cracked[u]),walk:['john --format=raw-md5 --wordlist=audit/wordlist.txt audit/hashes.txt','john --show --format=raw-md5 audit/hashes.txt'],explain:'Compare the cracked list with users in hashes.txt.'}
   ]}}

/* ---------- LAB 16: DLP search ---------- */
function lab_dlp(r){
  const fs=new FS('/home/student');const ssn=()=>`${r.int(100,899)}-${r.int(10,99)}-${r.int(1000,9999)}`;const card=()=>`4${r.int(100,999)}-${r.int(1000,9999)}-${r.int(1000,9999)}-${r.int(1000,9999)}`;
  const f={'hr/onboarding.txt':`New hire ${r.pick(['Lee','Ortiz','Nair'])}\nSSN: ${ssn()}\nStart date: Jan 4`,'finance/refunds.csv':`id,name,card\n1,Smith,${card()}\n2,Jones,${card()}`,'sales/pipeline.txt':'Q1 pipeline: 12 deals, no customer data.','it/notes.txt':`Reset ticket 4412 for ${r.pick(['Lee','Ortiz'])}\nTemp SSN ref: ${ssn()}`,'public/press.txt':'Press release: new office opens.','legal/hold.txt':'Legal hold list. Case id 77-2201.'};
  for(const k of Object.keys(f))fs.add('/home/student/share/'+k,{content:f[k]});
  const ssnFiles=Object.keys(f).filter(k=>/\d{3}-\d{2}-\d{4}/.test(f[k])).sort();const cardFiles=Object.keys(f).filter(k=>/\d{4}-\d{4}-\d{4}-\d{4}/.test(f[k]));
  return{fs,prompt:lprompt(fs),exec(){return null},help:"grep -rE '[0-9]{3}-[0-9]{2}-[0-9]{4}' share    (-r recurse, -E ignored: patterns are regex, -l list files, -c count)\nls, cat, cd.",
   tasks:[
    {q:'How many files in share/ contain a string shaped like a US Social Security number (###-##-####)?',answers:[String(ssnFiles.length)],walk:["grep -rl '[0-9]{3}-[0-9]{2}-[0-9]{4}' share | wc -l"],explain:'-r recurses, -l lists matching files only, wc -l counts. A DLP rule uses the same kind of pattern match.'},
    {q:'Which file in share/ holds payment card numbers? Answer with its path under share (for example dir/file.txt).',answers:cardFiles,walk:["grep -rl '[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{4}' share"],explain:'Card numbers are 16 digits, here grouped by four.'},
    {q:'Which DLP deployment point watches data leaving the network edge?',choices:['Network DLP','Endpoint DLP','Storage DLP','Backup encryption'],correct:0,explain:'Network DLP inspects traffic at the egress. Endpoint DLP watches the device; storage DLP scans data at rest.'}
   ]}}

/* ---------- LAB 17: binary analysis ---------- */
function lab_binary(r){
  const fs=new FS('/home/student');const url=`http://${r.pick(['upd','cdn','api'])}-${r.hex(4)}.example.net/${r.pick(['gate.php','bin','stage2'])}`;const mut=`Global\\${r.hex(8)}`;
  const files={'holiday.jpg':{type:'PE32 executable (GUI) Intel 80386, for MS Windows',strs:['!This program cannot be run in DOS mode.','UPX0','UPX1',url,mut]},'notes.txt':{type:'ASCII text',strs:['meeting at 3']},'tool.bin':{type:'ELF 64-bit LSB executable, x86-64',strs:['/lib64/ld-linux-x86-64.so.2','libc.so.6','usage: tool [-v]']},'invoice.pdf':{type:'PDF document, version 1.7',strs:['%PDF-1.7','/Type /Catalog']}};
  for(const[n,o]of Object.entries(files))fs.add('/home/student/samples/'+n,{content:o.type+'\n'+o.strs.join('\n'),_t:o.type,_s:o.strs,size:r.int(3000,90000)});
  return{fs,prompt:lprompt(fs),exec(a){const c=a[0];const e=a[1]&&fs.get(a[1]);
     if(c==='file'){if(!e)return `${a[1]}: cannot open (No such file or directory)`;return `${a[1]}: ${e._t}`}
     if(c==='strings'){if(!e)return `strings: '${a[1]}': No such file`;return e._s.join('\n')}
     if(c==='sha256sum'){if(!e)return `sha256sum: ${a[1]}: No such file or directory`;return `${sha256(e._t+e._s.join(''))}  ${a[1]}`}
     if(c==='cat')return 'cat: binary file: use strings or file';return null},
   help:'file FILE, strings FILE, sha256sum FILE, ls samples',
   tasks:[
    {q:'Which file in samples/ is a Windows executable pretending to be an image? Answer with the file name.',answers:['holiday.jpg'],walk:['file samples/holiday.jpg'],explain:'file inspects magic bytes, not the extension. PE32 executable means a Windows program.'},
    {q:'What URL is embedded in that file? (Use strings.)',answers:[url],walk:['strings samples/holiday.jpg'],explain:'strings pulls printable text from a binary. Embedded URLs often show command-and-control or download locations.'},
    {q:'The strings UPX0 and UPX1 suggest what about the sample?',choices:['It was packed with UPX','It uses SSL/TLS','It is a Linux driver','It is digitally signed'],correct:0,explain:'UPX0 and UPX1 are section names from the UPX packer. Packing hides code from static analysis.'},
    {q:'What is the mutex name found in the sample? Answer exactly as shown.',answers:[mut],walk:['strings samples/holiday.jpg | grep Global'],explain:'Malware often creates a named mutex so only one copy runs. It is a useful indicator.'}
   ]}}

/* ---------- LAB 18: web app attacks via curl ---------- */
function lab_web(r){
  const fs=new FS('/home/student');const host=r.pick(['web01','shop','intranet']);const sku=`INT-${r.int(1000,9999)}`;const hostname=`${r.pick(['app','prod','srv'])}-${r.hex(3)}.corp.lan`;const hidden=`/${r.pick(['backup','admin-old','staging'])}`;
  const prods=[{id:1,n:'Notebook',p:5},{id:2,n:'Stapler',p:9},{id:3,n:'Desk lamp',p:24},{id:99,n:`Internal item ${sku}`,p:0,h:true}];
  fs.add('/home/student/notes.txt',{content:`Target: http://${host}.lab`});
  const q=u=>{const m=u.match(/^https?:\/\/[^\/]+(\/[^?]*)(?:\?(.*))?$/);if(!m)return 'curl: (3) URL using bad/illegal format';const path=m[1];const params={};(m[2]||'').split('&').filter(Boolean).forEach(kv=>{const[k,...v]=kv.split('=');params[k]=decodeURIComponent((v.join('=')||'').replace(/\+/g,' '))});
    if(path==='/robots.txt')return `User-agent: *\nDisallow: ${hidden}/\nDisallow: /cart`;
    if(path==='/product'){const id=params.id;if(id===undefined)return 'HTTP 400 missing id';if(/^\d+$/.test(id)){const p=prods.find(x=>x.id==+id&&!x.h);return p?`<h1>${p.n}</h1><p>$${p.p}</p>`:'<p>No such product</p>'}
      if(/\b(or|OR)\b\s+1\s*=\s*1|'\s*or\s*'1'\s*=\s*'1/i.test(id))return prods.map(p=>`<h1>${p.n}</h1><p>$${p.p}</p>`).join('\n');return "HTTP 500: You have an error in your SQL syntax near '"+id.slice(0,12)+"'"}
    if(path==='/search'){return `<p>Results for: ${params.q||''}</p>`}
    if(path==='/download'){const f=params.file||'';if(/\.\.\//.test(f)&&/hostname$/.test(f))return hostname;if(/\.\.\//.test(f))return 'No such file';if(f==='manual.pdf')return '[PDF bytes]';return 'HTTP 404'}
    return 'HTTP 404 Not Found'};
  return{fs,prompt:lprompt(fs),exec(a){if(a[0]!=='curl')return null;const u=a.slice(1).filter(x=>!x.startsWith('-'))[0];if(!u)return 'curl: try curl "http://'+host+'.lab/robots.txt"';return q(u)},
   help:`curl "http://${host}.lab/PATH?param=value"\nPaths to explore: /robots.txt /product?id=1 /search?q=hello /download?file=manual.pdf\nQuote the URL so the shell does not split it.`,
   tasks:[
    {q:'Which path does robots.txt ask crawlers to avoid first? Answer with the path, for example /cart.',answers:[hidden+'/'],walk:[`curl "http://${host}.lab/robots.txt"`],explain:'robots.txt lists Disallow paths. Attackers read it for interesting directories.'},
    {q:'The /product page builds a SQL query from id. Retrieve the hidden internal item. What is its SKU code?',answers:[sku],walk:[`curl "http://${host}.lab/product?id=1 OR 1=1"`],explain:"Appending OR 1=1 makes the WHERE clause always true, so every row returns, including hidden ones. Defense: parameterized queries."},
    {deduce:true,q:'Which parameter is reflected without encoding (reflected XSS)? Test search?q=<b>x</b> and download?file= .',answers:['q'],walk:[`curl "http://${host}.lab/search?q=<b>x</b>"`],explain:'Reflected input that comes back as raw HTML allows script injection. Defense: output encoding.'},
    {q:'Use directory traversal on /download to read ../../etc/hostname. What is the hostname?',answers:[hostname],walk:[`curl "http://${host}.lab/download?file=../../etc/hostname"`],explain:'../ sequences climb out of the intended folder. Defense: canonicalize and validate paths against an allow-list.'}
   ]}}

/* ---------- LAB 19: SIEM ---------- */
function lab_siem(r){
  const fs=new FS('/home/student');const E=[];const srcs=[`203.0.113.${r.int(5,99)}`,`198.51.100.${r.int(5,99)}`,`192.0.2.${r.int(5,99)}`,`10.4.4.${r.int(5,99)}`];const users=['admin','jlee','svc_backup','mortiz'];
  const big=srcs[0];
  for(let i=0;i<70;i++){const fail=r.f()<0.6;const s=fail&&r.f()<0.55?big:r.pick(srcs);E.push({time:`2026-12-02T0${r.int(0,9)}:${pad(r.int(0,59),2,'0')}:${pad(r.int(0,59),2,'0')}`,host:r.pick(['dc01','vpn01','web01']),user:r.pick(users),src:s,action:fail?'failure':'success',eventid:fail?4625:4624})}
  E.sort((a,b)=>a.time<b.time?-1:1);
  const cnt={};E.filter(e=>e.action==='failure').forEach(e=>cnt[e.src]=(cnt[e.src]||0)+1);let top=Object.keys(cnt).sort((a,b)=>cnt[b]-cnt[a])[0];
  const ties=Object.values(cnt).filter(v=>v===cnt[top]).length>1;if(ties){for(let i=0;i<3;i++)E.push({time:'2026-12-02T09:59:59',host:'vpn01',user:'admin',src:top,action:'failure',eventid:4625})}
  cnt[top]=E.filter(e=>e.action==='failure'&&e.src===top).length;
  const adminFail=E.filter(e=>e.user==='admin'&&e.action==='failure').length;const succ=E.filter(e=>e.action==='success'&&e.src===big).length;
  function search(q){const terms=q.replace(/^search\s+/i,'').split(/\s+/).filter(Boolean);let list=E;for(const t of terms){const m=t.match(/^(\w+)=(.+)$/);if(!m)return {err:`Error in search: unsupported term '${t}'. Use field=value.`};list=list.filter(e=>String(e[m[1]])===m[2])}return {list}}
  const fmt=e=>`${e.time} host=${e.host} user=${e.user} src=${e.src} action=${e.action} EventID=${e.eventid}`;
  return{fs,prompt:()=>'siem> ',exec(a,L,raw){return null},custom:true,
   run(line){const segs=splitPipes(line);const s0=segs[0];if(!/^search\b/i.test(s0))return 'Commands start with: search field=value [field=value] | stats count by FIELD | head N\nFields: time host user src action eventid';
     const r2=search(s0);if(r2.err)return r2.err;let out;let list=r2.list;out=list.map(fmt).join('\n');
     for(const s of segs.slice(1)){const t=tokenize(s);if(t[0]==='stats'&&t[1]==='count'&&t[2]==='by'){const f=t[3];if(!list.length||!(f in list[0]))return `Error: unknown field ${f}`;const c={};list.forEach(e=>c[e[f]]=(c[e[f]]||0)+1);const rows=Object.entries(c).sort((x,y)=>y[1]-x[1]);out=`${padr(f,20)}count\n`+rows.map(([k,v])=>`${padr(k,20)}${v}`).join('\n');list=[]}else if(t[0]==='head'){out=out.split('\n').slice(0,+t[1]||10).join('\n')}else if(t[0]==='count'){out=String(list.length)}else return `Error: unknown command '${t[0]}'`}
     return out},
   help:'search action=failure | stats count by src\nsearch user=admin action=failure | count\nsearch eventid=4624 src=IP | count\nsearch field=value ... | head 5',
   tasks:[
    {q:'Which source IP has the most failed logins? (action=failure)',answers:[top],walk:['search action=failure | stats count by src'],explain:'stats count by src groups failures per source; the first row is the largest. Event ID 4625 is a failed Windows logon.'},
    {q:'How many failed logons were there for the user admin?',answers:[String(adminFail)],walk:['search user=admin action=failure | count'],explain:'Narrow by both fields, then count. Repeated failures on admin from one source suggest brute force.'},
    {q:`How many successful logons (EventID 4624) came from ${big}?`,answers:[String(succ)],walk:[`search eventid=4624 src=${big} | count`],explain:'A successful logon from an address that also fails a lot can mean a brute-force or spraying attack that eventually worked.'}
   ]}}
