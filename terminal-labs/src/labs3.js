/* ---------- LAB 10: PowerShell inventory ---------- */
function guid(r){const h=r.hex(32).toUpperCase();return `{${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}}`}
function lab_powershell(r){
  const fs=new FS('C:/Users/student',true);
  const apps=r.shuffle(['Python Launcher','Notepad++','7-Zip','VLC media player','Git','Zoom Workplace','Node.js','Acme Backup Agent']).slice(0,6).map(n=>({Name:n,Version:`${r.int(1,12)}.${r.int(0,9)}.${r.int(0,99)}`,IdentifyingNumber:guid(r)}));
  const target=r.pick(apps);
  const svcNames=['Spooler','W32Time','WinRM','BITS','Dnscache','wuauserv','RemoteRegistry','Schedule'];
  const svc=svcNames.map(n=>({Name:n,Status:'Running',StartType:'Automatic'}));
  const stopped=r.pick(['BITS','wuauserv','W32Time']);svc.find(s=>s.Name===stopped).Status='Stopped';
  svc.find(s=>s.Name==='RemoteRegistry').StartType='Manual';svc.find(s=>s.Name==='RemoteRegistry').Status='Running';
  const content='Quarterly numbers '+r.hex(10);fs.add('C:/Users/student/Documents/report.txt',{content});fs.add('C:/Users/student/Documents/readme.txt',{content:'notes'});
  return{os:'win',fs,prompt:()=>`PS ${fs.cwd.replace(/\//g,'\\')}> `,exec(a,L,raw){const c=a[0].toLowerCase();
     if(c==='get-wmiobject'||c==='get-ciminstance'){if(/win32_product/i.test(raw))return{rows:apps.map(x=>Object.assign({},x)),cols:['Name','Version','IdentifyingNumber']};return `${a[0]} : Invalid class (try Win32_Product)`}
     if(c==='get-service')return{rows:svc.map(x=>Object.assign({},x)),cols:['Status','Name','StartType']};
     if(c==='get-filehash'){let alg='SHA256',f=null;for(let i=1;i<a.length;i++){if(/^-algorithm$/i.test(a[i])){alg=(a[++i]||'').toUpperCase()}else if(/^-path$/i.test(a[i])){f=a[++i]}else if(!a[i].startsWith('-')&&!f)f=a[i]}const e=f&&fs.get(f);if(!e)return `Get-FileHash : Cannot find path '${f}' because it does not exist.`;
       if(alg!=='SHA256'&&alg!=='MD5')return 'Get-FileHash : Algorithm not supported in this lab. Use SHA256 or MD5.';const h=(alg==='MD5'?md5:sha256)(e.content).toUpperCase();return `\nAlgorithm       Hash\n---------       ----\n${padr(alg,15)} ${h}`.replace(/\n$/,'')}
     return null},
   help:'Get-WmiObject -Class Win32_Product | Select-Object Name,IdentifyingNumber\nGet-Service | Where-Object { $_.Status -eq "Stopped" }\nGet-FileHash -Algorithm SHA256 .\\Documents\\report.txt\nAlso: dir, cd, Get-Content, Select-String, Measure-Object.',
   tasks:[
    {q:`What are the first 8 alphanumeric characters of the IdentifyingNumber for ${target.Name}? (Ignore the opening brace.)`,answers:[target.IdentifyingNumber.slice(1,9)],walk:['Get-WmiObject -Class Win32_Product | Select-Object Name,IdentifyingNumber'],explain:'Win32_Product lists installed software. IdentifyingNumber is the product GUID in braces.'},
    {q:'Which service is set to start Automatically but is currently Stopped?',answers:[stopped],walk:['Get-Service | Where-Object { $_.Status -eq "Stopped" }'],explain:'Where-Object filters objects by property. Read Name for the Stopped row, and confirm StartType.'},
    {q:'What are the last 8 characters of the SHA256 hash of Documents\\report.txt?',answers:[sha256(content).slice(-8)],walk:['Get-FileHash -Algorithm SHA256 .\\Documents\\report.txt'],explain:'Get-FileHash prints the 64-character hash. Take the last eight.'},
    {q:'How many services are currently Running?',answers:[String(svc.filter(s=>s.Status==='Running').length)],walk:['Get-Service | Where-Object { $_.Status -eq "Running" } | Measure-Object'],explain:'Filter, then Measure-Object counts the rows.'}
   ]}}

/* ---------- LAB 11: sms.db with sqlite3 ---------- */
function lab_sqlite(r){
  const fs=new FS('/home/student');const exts=['heic','jpg','png','mov'];
  const att=[];for(let i=1;i<=8;i++)att.push({ROWID:i,filename:`IMG_${r.int(1000,9999)}.${r.pick(exts)}`,mime_type:'image/x',total_bytes:r.int(20000,900000)});
  const msgs=['see you at 5','sending the photo now','look at this','call me later','lunch tomorrow?','received, thanks','happy birthday','meet at the gate','here is the receipt','forwarding that file'].map((t,i)=>({ROWID:10+i,text:t,date:`2026-11-${pad(r.int(1,28),2,'0')}`,is_from_me:r.int(0,1),handle_id:r.int(1,3)}));
  const join=att.slice(0,6).map((x,i)=>({message_id:msgs[i+2].ROWID,attachment_id:x.ROWID}));
  const T={attachment:att,message_attachment_join:join,message:msgs};
  const tgt=r.int(2,6);const tm=join.find(j=>j.attachment_id===tgt).message_id;const tmsg=msgs.find(m=>m.ROWID===tm);
  fs.add('/home/student/backup/Library/SMS/sms.db',{content:'SQLite format 3',size:204800});fs.add('/home/student/backup/Manifest.plist',{content:'iOS backup manifest'});
  function sql(q){q=q.trim().replace(/;$/,'');let m=q.match(/^select\s+(.+?)\s+from\s+(\w+)(?:\s+where\s+(\w+)\s*=\s*'?([^']+?)'?)?(?:\s+order by\s+(\w+))?$/i);if(!m)return 'Error: only simple SELECT col[,col]|* FROM table [WHERE col = value] is supported';
    const[,cols,tab,wc,wv]=m;const rows=T[tab.toLowerCase()];if(!rows)return `Error: no such table: ${tab}`;let list=rows;if(wc){if(!(wc in rows[0]))return `Error: no such column: ${wc}`;list=rows.filter(x=>String(x[wc])===wv)}
    const cs=cols.trim()==='*'?Object.keys(rows[0]):cols.split(',').map(s=>s.trim());for(const c of cs)if(!(c in rows[0]))return `Error: no such column: ${c}`;return list.map(x=>cs.map(c=>x[c]).join('|')).join('\n')}
  return{fs,prompt:lprompt(fs),exec(a){if(a[0]!=='sqlite3')return null;const db=a[1];if(!db||!fs.get(db))return `Error: unable to open database "${db}"`;const q=a.slice(2).join(' ');if(!q)return 'This lab runs one statement at a time. Example: sqlite3 backup/Library/SMS/sms.db ".tables"';
      if(q==='.tables')return 'attachment                message                 \nmessage_attachment_join';if(/^\.schema/.test(q))return 'CREATE TABLE attachment (ROWID, filename, mime_type, total_bytes);\nCREATE TABLE message_attachment_join (message_id, attachment_id);\nCREATE TABLE message (ROWID, text, date, is_from_me, handle_id);';return sql(q)},
   help:'sqlite3 backup/Library/SMS/sms.db ".tables"\nsqlite3 backup/Library/SMS/sms.db "SELECT * FROM attachment WHERE ROWID = 5"',
   tasks:[
    {q:`In sms.db, what is the filename of the attachment with ROWID ${tgt}?`,answers:[att[tgt-1].filename],walk:[`sqlite3 backup/Library/SMS/sms.db "SELECT filename FROM attachment WHERE ROWID = ${tgt}"`],explain:'The attachment table stores filenames. ROWID is the key.'},
    {q:`Which message_id is linked to attachment_id ${tgt} in message_attachment_join?`,answers:[String(tm)],walk:[`sqlite3 backup/Library/SMS/sms.db "SELECT message_id FROM message_attachment_join WHERE attachment_id = ${tgt}"`],explain:'The join table maps attachments to messages.'},
    {q:`What is the text of the message that accompanied attachment ${tgt}?`,answers:[tmsg.text],walk:[`sqlite3 backup/Library/SMS/sms.db "SELECT text FROM message WHERE ROWID = ${tm}"`],explain:'Use the message_id as ROWID in the message table.'}
   ]}}

/* ---------- LAB 12: airodump-ng ---------- */
function lab_airodump(r){
  const fs=new FS('/home/student');const encs=[['WPA2','CCMP','PSK'],['WEP','WEP',''],['WPA','TKIP','PSK'],['OPN','',''],['WPA2','CCMP','MGT']];
  const names=r.shuffle(['CorpWiFi','GuestNet','Printer-A','Lobby','Cafe_Free','Warehouse']).slice(0,5);
  const mac=()=>Array.from({length:6},()=>r.hex(2).toUpperCase()).join(':');
  const aps=names.map((n,i)=>({bssid:mac(),pwr:-r.int(30,85),beacons:r.int(50,900),ch:r.pick([1,6,11,36]),enc:encs[i][0],cipher:encs[i][1],auth:encs[i][2],essid:n}));
  const clients=[];for(let i=0;i<6;i++)clients.push({st:mac(),ap:r.pick(aps)});
  const busy=aps.map(a=>({a,n:clients.filter(c=>c.ap===a).length})).sort((x,y)=>y.n-x.n)[0];const wep=aps.find(a=>a.enc==='WEP'),opn=aps.find(a=>a.enc==='OPN');const cl=clients[0];
  const render=()=>`CH  ${r.int(1,11)} ][ Elapsed: 42 s ][ 2026-12-02 09:40\n\n BSSID              PWR  Beacons  #Data, #/s  CH   MB   ENC CIPHER AUTH ESSID\n\n`+aps.map(a=>` ${a.bssid}  ${pad(a.pwr,3)}  ${pad(a.beacons,7)}  ${pad(r.int(0,300),6)}, ${pad(r.int(0,9),2)}  ${pad(a.ch,2)}  130   ${padr(a.enc,4)} ${padr(a.cipher,6)} ${padr(a.auth,4)} ${a.essid}`).join('\n')+`\n\n BSSID              STATION            PWR   Rate    Lost  Frames  Notes  Probes\n\n`+clients.map(c=>` ${c.ap.bssid}  ${c.st}  ${pad(-r.int(30,80),3)}   0 - 6      0     ${pad(r.int(20,500),4)}`).join('\n');
  const frozen=render();fs.add('/home/student/captures/scan1.txt',{content:frozen});
  return{fs,prompt:lprompt(fs),exec(a){if(a[0]==='airodump-ng')return 'This lab is read-only. Review the saved output: cat captures/scan1.txt';return null},
   help:'cat captures/scan1.txt | grep, head, wc.\nThe top table lists access points; the bottom table lists stations (clients) by the BSSID they are attached to.',
   tasks:[
    {q:'What is the BSSID of the access point that uses WEP?',answers:[wep.bssid.toLowerCase()],walk:['grep WEP captures/scan1.txt'],explain:'The ENC column shows WEP, WPA, WPA2 or OPN. WEP has a 24-bit IV, which repeats and allows key recovery.'},
    {q:`The client with STATION ${cl.st} is attached to which network? Answer with the ESSID.`,answers:[cl.ap.essid],walk:[`grep ${cl.st} captures/scan1.txt`,`grep ${cl.ap.bssid} captures/scan1.txt`],explain:'The bottom table shows the BSSID each station is attached to. Look that BSSID up in the top table for the ESSID.'},
    {q:'Which ESSID has no encryption (ENC shows OPN)?',answers:[opn.essid],walk:['grep OPN captures/scan1.txt'],explain:'OPN means open: no encryption or authentication.'},
    {q:`How many stations are attached to the network named ${busy.a.essid}? (Hint: a grep for its BSSID also matches the access point row.)`,answers:[String(busy.n)],walk:[`grep -c ${busy.a.bssid} captures/scan1.txt`],explain:'The BSSID appears once in the AP table and once per attached station. Subtract one.',offset:-1}
   ]}}
