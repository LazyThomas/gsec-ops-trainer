const lprompt=fs=>()=>`student@lab:${fs.cwd.replace('/home/student','~')}$ `;

/* ---------- LAB 5: nmap + ndiff ---------- */
function lab_ndiff(r){
  const fs=new FS('/home/student');
  const svc={22:'ssh',80:'http',443:'https',445:'microsoft-ds',3389:'ms-wbt-server',8080:'http-proxy',21:'ftp',23:'telnet',3306:'mysql',5900:'vnc'};
  const ports=Object.keys(svc).map(Number);
  const base=`10.50.${r.int(1,9)}`;const hosts=[];while(hosts.length<5){const h=`${base}.${r.int(10,200)}`;if(!hosts.includes(h))hosts.push(h)}
  const A={},B={};
  hosts.forEach(h=>{A[h]=r.shuffle(ports).slice(0,r.int(2,3)).sort((x,y)=>x-y)});
  const newHost=`${base}.${r.int(201,250)}`;
  const hOpen=hosts[0],hClose=hosts[1];
  hosts.forEach(h=>B[h]=A[h].slice());
  const opened=r.pick(ports.filter(p=>!A[hOpen].includes(p)));B[hOpen].push(opened);B[hOpen].sort((x,y)=>x-y);
  const closed=A[hClose][0];B[hClose]=B[hClose].filter(p=>p!==closed);
  B[newHost]=[22,r.pick([80,443])];
  const xml=(S,d)=>`<?xml version="1.0"?>\n<nmaprun scanner="nmap" args="nmap -sS -oX scan.xml ${base}.0/24" start="${d}">\n`+Object.keys(S).sort().map(h=>`<host><address addr="${h}"/><ports>`+S[h].map(p=>`<port protocol="tcp" portid="${p}"><state state="open"/><service name="${svc[p]||'unknown'}"/></port>`).join('')+`</ports></host>`).join('\n')+'\n</nmaprun>';
  fs.add('/home/student/scans/monday.xml',{content:xml(A,'Mon Nov 30')});fs.add('/home/student/scans/friday.xml',{content:xml(B,'Fri Dec 4')});
  function ndiff(f1,f2){const e1=fs.get(f1),e2=fs.get(f2);if(!e1)return `ndiff: ${f1}: No such file`;if(!e2)return `ndiff: ${f2}: No such file`;
    const parse=e=>{const o={};e.content.split('\n').forEach(l=>{const h=l.match(/addr="([^"]+)"/);if(h){o.cur=h[1];o[h[1]]=[]}const p=l.matchAll(/portid="(\d+)"/g);for(const m of p)o[o.cur].push(+m[1])});delete o.cur;return o};
    const s1=parse(e1),s2=parse(e2);const out=['-Nmap scan initiated Mon Nov 30','+Nmap scan initiated Fri Dec 4',''];
    for(const h of Object.keys(Object.assign({},s1,s2)).sort()){const x=s1[h],y=s2[h];
      if(!x){out.push(`+Host ${h} is up`);y.forEach(p=>out.push(`+${p}/tcp open ${svc[p]||'unknown'}`));out.push('');continue}
      if(!y){out.push(`-Host ${h} is down`);continue}
      const rem=x.filter(p=>!y.includes(p)),add=y.filter(p=>!x.includes(p));
      if(rem.length||add.length){out.push(` ${h}:`);rem.forEach(p=>out.push(`-${p}/tcp open ${svc[p]||'unknown'}`));add.forEach(p=>out.push(`+${p}/tcp open ${svc[p]||'unknown'}`));out.push('')}}
    return out.join('\n').trimEnd()}
  return{fs,prompt:lprompt(fs),exec(a){if(a[0]==='ndiff'){const f=a.slice(1).filter(x=>!x.startsWith('-'));return f.length<2?'Usage: ndiff [OPTION] FILE1 FILE2':ndiff(f[0],f[1])}
     if(a[0]==='nmap')return 'Starting Nmap 7.94 ( https://nmap.org )\nnmap: this lab has no live network. Use the saved XML files in scans/ with ndiff.';return null},
   help:'ndiff OLD.xml NEW.xml   (scans are in ~/scans)\nAlso: ls, cat, cd, grep, wc, head, tail.',
   tasks:[
    {deduce:true,q:'Compare the two scans (earlier file first). Which existing host has a newly opened port? Answer as ip:port.',answers:[`${hOpen}:${opened}`],walk:['ndiff scans/monday.xml scans/friday.xml'],explain:"ndiff marks the old state with - and the new with +. A + port line under an existing host header is newly open."},
    {q:'Which IP address appears in the second scan but not in the first?',answers:[newHost],walk:['ndiff scans/monday.xml scans/friday.xml | grep Host'],explain:'A line starting with +Host ... is up marks a host that was not present in the earlier scan.'},
    {q:`Which port was open on ${hClose} in the first scan and is no longer open in the second?`,answers:[String(closed)],walk:['ndiff scans/monday.xml scans/friday.xml'],explain:'A - port line under that host header shows a port that went away.'}
   ]}}

/* ---------- LAB 6: Linux permissions ---------- */
function lab_perms(r){
  const fs=new FS('/home/student');
  const mk=(p,o)=>fs.add(p,o);
  const rwx=m=>[4,2,1].map(b=>m&b?'rwx'[[4,2,1].indexOf(b)]:'-').join('');
  const modes=[0o640,0o644,0o600,0o664,0o750,0o604,0o660,0o755];
  const file=r.pick(['payroll.csv','keys.txt','report.odt','backup.tar']);const fm=r.pick(modes);
  mk('/home/student/shared/'+file,{mode:fm,owner:'maya',group:'finance',content:'data'});
  mk('/home/student/shared/readme.txt',{mode:0o644,owner:'student',group:'student',content:'team notes'});
  mk('/home/student/shared/run.sh',{mode:0o750,owner:'student',group:'ops',content:'#!/bin/bash'});
  mk('/home/student/shared',{dir:true,mode:0o755});
  const stickyDir=r.pick(['/home/student/dropbox','/home/student/uploads','/home/student/scratch']);
  [ '/home/student/dropbox','/home/student/uploads','/home/student/scratch'].forEach(d=>mk(d,{dir:true,mode:d===stickyDir?0o1777:0o777,owner:'root',group:'root'}));
  mk('/home/student/script.sh',{mode:0o644,owner:'student',group:'student',content:'#!/bin/bash\necho hi'});
  mk('/home/student/tool',{mode:0o4755,owner:'root',group:'root',content:'[binary]'});
  const sym=r.pick(['rwxr-x---','rw-r-----','rwxrwxr--','rw-rw-r--']);const symOct=[0,3,6].map(i=>[...sym.slice(i,i+3)].reduce((s,c,j)=>s+(c!=='-'?[4,2,1][j]:0),0)).join('');
  return{fs,prompt:lprompt(fs),exec(){return null},help:'ls -l, ls -al, ls -ld DIR, chmod MODE FILE, cat, cd, grep.\nchmod accepts octal (640) or symbolic (u+x,g-w,o=).',
   tasks:[
    {q:`What are the three "everyone else" permission characters for shared/${file}?`,answers:[rwx(fm&7)],walk:[`ls -l shared/${file}`],explain:'The 10 characters are: type, owner (2-4), group (5-7), everyone else (8-10). Read the last three.'},
    {q:'Which of dropbox, uploads and scratch has the sticky bit set? Answer with the directory name.',answers:[stickyDir.split('/').pop()],walk:['ls -ld dropbox uploads scratch'],explain:'A t in the last position (drwxrwxrwt) is the sticky bit. Only the file owner, directory owner or root can delete files there.'},
    {q:'Which file in the home directory is setuid root? Answer with the file name.',answers:['tool'],walk:['ls -l'],explain:'An s in the owner execute position (-rwsr-xr-x) is setuid. The program runs with the owner (root) privileges.'},
    {q:`Set script.sh to ${sym} (${symOct} in octal) with chmod, then click Check my work.`,state:true,check:()=>fs.get('script.sh').mode===parseInt(symOct,8),walk:[`chmod ${symOct} script.sh`],explain:`Octal ${symOct} = ${sym}. Add the bits per triplet: r=4, w=2, x=1.`}
   ]}}

/* ---------- LAB 7: logrotate and logging ---------- */
function lab_logrotate(r){
  const fs=new FS('/home/student');const weeks=r.int(4,12);const svc=r.pick(['webapp','billing','portal']);const sig=r.pick(['HUP','USR1']);
  fs.add('/etc/logrotate.d/'+svc,{content:`/var/log/${svc}/*.log {\n    weekly\n    rotate ${weeks}\n    compress\n    delaycompress\n    missingok\n    notifempty\n    postrotate\n        /bin/kill -${sig} $(cat /var/run/${svc}.pid) 2>/dev/null || true\n    endscript\n}`});
  fs.add('/etc/logrotate.conf',{content:'weekly\nrotate 4\ncreate\ninclude /etc/logrotate.d'});
  fs.add('/etc/rsyslog.conf',{content:'module(load="imuxsock")\n*.info;mail.none;authpriv.none  /var/log/messages\nauthpriv.*  /var/log/secure\n*.* @@loghost.corp.lan:514'});
  fs.add(`/var/log/${svc}/app.log`,{content:'log lines'});
  const out={fs,prompt:lprompt(fs),exec(a){if(a[0]==='logrotate'&&a[1]==='-d'){const e=fs.get(a[2]);if(!e)return `error: stat of ${a[2]} failed: No such file or directory`;return `reading config file ${a[2]}\nHandling 1 logs\nrotating pattern: /var/log/${svc}/*.log  weekly (${weeks} rotations)\nempty log files are not rotated, old logs are removed\nconsidering log /var/log/${svc}/app.log\n  log needs rotating\nrunning postrotate script`}return null},
   help:'cat /etc/logrotate.d/NAME, logrotate -d CONFIG, cat /etc/rsyslog.conf, ls, grep.',
   tasks:[
    {q:`How many rotated copies does /etc/logrotate.d/${svc} keep?`,answers:[String(weeks)],walk:[`cat /etc/logrotate.d/${svc}`],explain:'rotate N keeps N old copies. With weekly rotation that is N weeks of history.'},
    {q:`Which signal does the postrotate script send? Answer HUP or USR1.`,answers:[sig],walk:[`grep kill /etc/logrotate.d/${svc}`],explain:'The postrotate to endscript block runs after rotation. SIGHUP (or USR1 for some daemons) tells the service to reopen its log file.'},
    {q:'Why send SIGHUP to a daemon after rotating its log?',choices:['To make the daemon start writing to the new log file','To archive the old log to a remote server','To flush memory buffers to disk','To delete the compressed log'],correct:0,explain:'After rotation the daemon still holds the old file open. The signal makes it reopen the path, so it writes to the new file.'},
    {deduce:true,q:'On which port and transport does rsyslog forward logs to the remote host? Answer like 514/tcp.',answers:['514/tcp'],walk:['cat /etc/rsyslog.conf'],explain:'@ is UDP and @@ is TCP. Syslog uses port 514.'}
   ]};return out}

/* ---------- LAB 8: auditd ---------- */
function lab_auditd(r){
  const fs=new FS('/home/student');const rules=[];
  const uid=r.int(1001,1099);const file=r.pick(['/etc/passwd','/etc/shadow','/etc/sudoers']);
  ['/etc/passwd','/etc/shadow','/etc/sudoers'].forEach(p=>fs.add(p,{content:'(protected)'}));
  fs.add('/etc/audit/rules.d/audit.rules',{content:'## First rule - delete all\n-D\n-b 8192\n-f 1\n# add watches below'});
  const events=[{k:'identity',f:'/etc/passwd',u:uid,t:'12/02/2026 08:14:09',exe:'/usr/sbin/usermod'},{k:'identity',f:'/etc/passwd',u:uid+1,t:'12/02/2026 09:02:41',exe:'/usr/bin/vi'},{k:'scope',f:'/etc/sudoers',u:uid,t:'12/02/2026 10:30:00',exe:'/usr/bin/visudo'}];
  const key=r.pick(['identity','wpassword','authfiles']);
  return{fs,prompt:()=>`student@lab:${fs.cwd.replace('/home/student','~')}# `,exec(a){
     if(a[0]==='auditctl'){const f=a[1];if(f==='-l')return rules.length?rules.join('\n'):'No rules';if(f==='-D'){rules.length=0;return 'No rules'}
       if(f==='-w'){const p=a[2];const pi=a.indexOf('-p'),ki=a.indexOf('-k');if(!fs.get(p))return `Error sending add rule data request (No such file or directory)`;const perms=pi>0?a[pi+1]:'rwxa';if(!/^[rwxa]+$/.test(perms))return 'Invalid permission';rules.push(`-w ${p} -p ${perms}${ki>0?' -k '+a[ki+1]:''}`);return ''}
       return 'Usage: auditctl -l | -D | -w PATH -p rwxa -k KEY'}
     if(a[0]==='ausearch'){const ki=a.indexOf('-k'),fi=a.indexOf('-f');const list=events.filter(e=>(ki>0?e.k===a[ki+1]:true)&&(fi>0?e.f===a[fi+1]:true));if(!list.length)return '<no matches>';
       return list.map(e=>`----\ntime->${e.t}\ntype=SYSCALL msg=audit(${e.t}): arch=c000003e syscall=257 success=yes uid=${e.u} auid=${e.u} exe="${e.exe}" key="${e.k}"\ntype=PATH msg=audit(${e.t}): item=0 name="${e.f}" nametype=NORMAL`).join('\n')}
     if(a[0]==='aureport')return 'Summary Report\n======================\nTotal events: '+events.length+'\nNumber of changes to accounts, groups, or roles: 2\nNumber of file watches: 3';
     return null},
   help:'auditctl -l | -D | -w PATH -p rwxa -k KEY\nausearch -k KEY | -f PATH      aureport\ncat /etc/audit/rules.d/audit.rules',
   tasks:[
    {q:`Add a watch on ${file} for writes and attribute changes (wa), with the key ${key}. Then click Check my work.`,state:true,check:()=>rules.some(x=>x===`-w ${file} -p wa -k ${key}`||x===`-w ${file} -p aw -k ${key}`),walk:[`auditctl -w ${file} -p wa -k ${key}`],explain:'-w names the path, -p picks permissions (r read, w write, x execute, a attribute change), -k tags events with a key for ausearch.'},
    {q:'Using ausearch on key identity, what uid made the earliest change to /etc/passwd (08:14)?',answers:[String(uid)],walk:['ausearch -k identity'],explain:'Each SYSCALL record shows uid, auid and the exe that touched the file. Compare the timestamps.'},
    {q:'You want to log every time a file is executed but not read or written. Which permission letter goes after -p?',answers:['x'],walk:[],explain:'-p x logs execution. r read, w write, a attribute change.'},
    {q:'How many ausearch events exist for /etc/sudoers?',answers:['1'],walk:['ausearch -f /etc/sudoers | grep -c type=SYSCALL'],explain:'-f searches by file path. Count SYSCALL records.'}
   ]}}

/* ---------- LAB 9: secedit (Windows) ---------- */
function lab_secedit(r){
  const fs=new FS('C:/Users/student',true);const T='C:/Windows/security/templates';
  const rights=['SeNetworkLogonRight','SeInteractiveLogonRight','SeDebugPrivilege','SeBackupPrivilege','SeShutdownPrivilege','SeSecurityPrivilege','SeTakeOwnershipPrivilege','SeRemoteInteractiveLogonRight'];
  const reg=['MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LimitBlankPasswordUse','MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA','MACHINE\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters\\RequireSecuritySignature'];
  const rm=r.shuffle(rights).slice(0,2);const regm=r.pick(reg);const sys=r.pick(['PasswordComplexity','MinimumPasswordLength','LockoutBadCount']);
  fs.add(T+'/MySecureTemplate.inf',{content:'[Unicode]\nUnicode=yes\n[Privilege Rights]\n'+rights.map(x=>`${x} = *S-1-5-32-544`).join('\n')});
  fs.add(T+'/hisecws.inf',{content:'[Unicode]\nUnicode=yes\n[System Access]\nPasswordComplexity = 1'});
  fs.add('C:/Users/student/readme.txt',{content:'Run secedit from the templates folder as Administrator.'});
  const mismatch=[...rm.map(x=>`Mismatch - ${x}`)];
  function build(){const L=['Analyze Security Policy completed','','Analyze Account Policies','  Match - MinimumPasswordAge','  Match - MaximumPasswordAge',`  ${sys==='MinimumPasswordLength'?'Mismatch':'Match'} - MinimumPasswordLength`,'','Analyze User Rights Assignment'];
    rights.forEach(x=>L.push('  '+(rm.includes(x)?'Mismatch':'Match')+' - '+x));L.push('','Analyze Registry Values',`  Mismatch - ${regm}`,'  Match - MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash','','Analyze Audit Policy','  Match - AuditSystemEvents');return L.join('\n')}
  const total=(build().match(/Mismatch/g)||[]).length;
  return{os:'win',fs,prompt:()=>`PS ${fs.cwd.replace(/\//g,'\\')}> `,exec(a){const c=a[0].toLowerCase();
     if(c==='secedit'||c==='secedit.exe'){const args=a.slice(1).map(x=>x.toLowerCase());if(!args.includes('/analyze'))return 'SECEDIT [/analyze | /configure | /export ...]  (this lab supports /analyze)';
       const g=k=>{const i=args.indexOf(k);return i>=0?a[i+2]:null};const db=g('/db'),cfg=g('/cfg'),lg=g('/log');
       if(!db||!cfg)return 'Error: /analyze needs /db and /cfg';const t=fs.get(cfg);if(!t)return `The system cannot find the file specified: ${cfg}`;
       fs.add(fs.norm(lg||'secedit.log'),{content:build()});fs.add(fs.norm(db),{content:'[sdb]',size:204800});
       return 'The task has completed successfully.\nSee log %windir%\\security\\logs\\scesrv.log for detail info.'}
     if(c==='ise'||c==='notepad'){const t=a[1]&&fs.get(a[1]);return t?`[PowerShell ISE opens ${a[1]}]\n${t.content}`:`ise : Cannot find path '${a[1]}'.`}
     return null},
   help:'cd C:\\Windows\\security\\templates\ndir\nsecedit /analyze /db .\\temp.sdb /cfg .\\MySecureTemplate.inf /log log.txt\nise .\\log.txt   |  Get-Content log.txt | Select-String Mismatch',
   tasks:[
    {deduce:true,q:'Analyze the system against MySecureTemplate.inf. Under User Rights Assignment, which two privileges or rights mismatch? Answer with both names separated by a comma.',answers:[rm.join(', '),rm.slice().reverse().join(', '),rm.join(',')],walk:['cd C:\\Windows\\security\\templates','secedit /analyze /db .\\temp.sdb /cfg .\\MySecureTemplate.inf /log log.txt','Get-Content log.txt | Select-String Mismatch'],explain:'Run from the templates folder. The log has one section per area; the Mismatch lines under Analyze User Rights Assignment name the rights.'},
    {q:'How many Mismatch lines does the whole log contain?',answers:[String(total)],walk:['cd C:\\Windows\\security\\templates','secedit /analyze /db .\\temp.sdb /cfg .\\MySecureTemplate.inf /log log.txt','Get-Content log.txt | Select-String Mismatch | Measure-Object'],explain:'Select-String filters lines, Measure-Object counts them.'},
    {q:'Which registry value in the log is a mismatch? Answer with the last path component.',answers:[regm.split('\\').pop()],walk:['cd C:\\Windows\\security\\templates','secedit /analyze /db .\\temp.sdb /cfg .\\MySecureTemplate.inf /log log.txt','Get-Content log.txt | Select-String Registry','Get-Content log.txt | Select-String Mismatch'],explain:'Registry values appear under Analyze Registry Values. Take the last backslash-separated name.'}
   ]}}
