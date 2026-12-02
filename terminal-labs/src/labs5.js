/* ---------- LAB 20: Windows process exploration ---------- */
function lab_procs(r){
  const fs=new FS('C:/Users/student',true);
  const names=['explorer','svchost','chrome','teams','outlook','lsass','winlogon','updater_svc'];
  const P=names.map((n,i)=>({Name:n,Id:1000+i*r.int(7,40),CPU:r.int(1,300),Path:`C:\\Windows\\System32\\${n}.exe`}));
  const bad=P.find(p=>p.Name==='updater_svc');bad.Path=`C:\\Users\\student\\AppData\\Local\\Temp\\${r.hex(6)}\\updater_svc.exe`;bad.CPU=r.int(310,400);
  const ext=`185.${r.int(1,254)}.${r.int(1,254)}.${r.int(1,254)}`;const port=r.pick([4444,8081,9001]);
  const C=[{LocalPort:49701,RemoteAddress:'142.250.80.46',RemotePort:443,State:'Established',OwningProcess:P[2].Id},{LocalPort:49712,RemoteAddress:ext,RemotePort:port,State:'Established',OwningProcess:bad.Id},{LocalPort:135,RemoteAddress:'0.0.0.0',RemotePort:0,State:'Listen',OwningProcess:P[1].Id},{LocalPort:49733,RemoteAddress:'52.96.0.5',RemotePort:443,State:'Established',OwningProcess:P[4].Id}];
  const top=P.slice().sort((a,b)=>b.CPU-a.CPU)[0];
  return{os:'win',fs,prompt:()=>`PS ${fs.cwd.replace(/\//g,'\\')}> `,exec(a,L,raw){const c=a[0].toLowerCase();
     if(c==='get-process'){const i=a.findIndex(x=>/^-id$/i.test(x));if(i>0){const p=P.find(x=>x.Id===+a[i+1]);return p?{rows:[{Name:p.Name,Id:p.Id,CPU:p.CPU,Path:p.Path}],cols:['Name','Id','CPU','Path']}:`Get-Process : Cannot find a process with the process identifier ${a[i+1]}.`}
       return{rows:P.map(p=>({Name:p.Name,Id:p.Id,CPU:p.CPU,Path:p.Path})),cols:['Name','Id','CPU','Path']}}
     if(c==='get-nettcpconnection')return{rows:C.map(x=>Object.assign({},x)),cols:['LocalPort','RemoteAddress','RemotePort','State','OwningProcess']};
     return null},
   help:'Get-Process | Sort-Object CPU -Descending | Select-Object -First 3\nGet-Process -Id 1234\nGet-NetTCPConnection | Where-Object { $_.State -eq "Established" }',
   tasks:[
    {q:'Which process has used the most CPU? Answer with the process name.',answers:[top.Name],walk:['Get-Process | Sort-Object CPU -Descending | Select-Object -First 3'],explain:'Sort-Object CPU -Descending puts the busiest process first.'},
    {q:'Which remote IP address is the established connection on a non-standard port connected to?',answers:[ext],walk:['Get-NetTCPConnection | Where-Object { $_.State -eq "Established" }'],explain:'Web traffic uses 443. A long-lived connection to an odd port such as 4444 is a classic reverse-shell sign.'},
    {q:'What is the name of the process that owns that suspicious connection? Use its OwningProcess id.',answers:['updater_svc'],walk:['Get-NetTCPConnection','Get-Process -Id '+bad.Id],explain:'OwningProcess is the PID. Get-Process -Id maps it to a name and path.'},
    {q:'The suspicious process runs from which top-level folder under C:\\Users\\student? Answer with the folder name after \\student\\ (for example Documents).',answers:['AppData'],walk:['Get-Process -Id '+bad.Id],explain:'Legitimate Windows services run from System32. A binary in AppData\\Local\\Temp is a red flag.'}
   ]}}

/* ---------- LAB 21: Windows file permissions ---------- */
function lab_acl(r){
  const fs=new FS('C:/Users/student',true);
  const folders=['Finance','HR','Projects'];const gmap={Finance:'CORP\\Finance-Staff',HR:'CORP\\HR-Staff',Projects:'CORP\\Eng-Team'};
  const lvl={Finance:'(M)',HR:'(F)',Projects:'(RX)'};
  const acl={};folders.forEach(f=>{acl[f]=[`NT AUTHORITY\\SYSTEM:(I)(F)`,`BUILTIN\\Administrators:(I)(F)`,`${gmap[f]}:(OI)(CI)${lvl[f]}`]});
  folders.forEach(f=>fs.add('C:/Users/student/Shared/'+f,{dir:true}));fs.add('C:/Users/student/Shared/Finance/budget.xlsx',{content:'x'});
  const inh=r.pick(folders);acl[inh].push('BUILTIN\\Users:(I)(RX)');
  const state={granted:[]};const names={F:'Full control',M:'Modify',RX:'Read & execute',R:'Read'};
  return{os:'win',fs,prompt:()=>`PS ${fs.cwd.replace(/\//g,'\\')}> `,exec(a,L,raw){const c=a[0].toLowerCase();
     if(c==='icacls'){const p=a[1];const f=folders.find(x=>p&&p.replace(/\\/g,'/').toLowerCase().endsWith('/'+x.toLowerCase()));if(!f)return `${p}: The system cannot find the file specified.`;
       const gi=a.findIndex(x=>/^\/grant$/i.test(x));if(gi>0){const m=a[gi+1].match(/^(.+):(\(.+\))$/);if(!m)return 'Invalid parameter';acl[f].push(`${m[1]}:${m[2]}`);state.granted.push([f,m[1],m[2]]);return `processed file: ${p}\nSuccessfully processed 1 files; Failed processing 0 files`}
       return acl[f].map((x,i)=>(i===0?p+' ':padr('',(p||'').length+1))+x).join('\n')+'\n\nSuccessfully processed 1 files; Failed processing 0 files'}
     if(c==='get-acl'){const p=a[1];const f=folders.find(x=>p&&p.replace(/\\/g,'/').toLowerCase().endsWith('/'+x.toLowerCase()));if(!f)return `Get-Acl : Cannot find path '${p}'.`;return `\nPath   : ${p}\nOwner  : BUILTIN\\Administrators\nAccess :\n${acl[f].map(x=>'         '+x).join('\n')}`}
     return null},
   help:'icacls C:\\Users\\student\\Shared\\Finance\nicacls PATH /grant "CORP\\Interns:(RX)"\nGet-Acl PATH   |   dir C:\\Users\\student\\Shared',
   tasks:[
    {q:'Which group has Full control (F) on the HR folder? Answer with the group name after the backslash (e.g. Eng-Team), not SYSTEM or Administrators.',answers:['HR-Staff'],walk:['icacls C:\\Users\\student\\Shared\\HR'],explain:'icacls prints ACEs. (F) is Full control, (M) Modify, (RX) Read & execute. (OI)(CI) means object and container inheritance.'},
    {q:'What does the (M) permission mean on the Finance folder entry? Choose one.',choices:['Modify','Manage','Mandatory','Move only'],correct:0,explain:'(M) Modify: read, write, execute and delete, but not change permissions or take ownership.'},
    {q:`Which folder shows an inherited entry for BUILTIN\\Users? Answer with the folder name.`,answers:[inh],walk:['icacls C:\\Users\\student\\Shared\\Finance','icacls C:\\Users\\student\\Shared\\HR','icacls C:\\Users\\student\\Shared\\Projects'],explain:'(I) marks an inherited ACE, passed down from a parent. Permissions stack: the effective right is the union of allows, and any deny wins.'},
    {q:'Give CORP\\Interns Read & execute (RX) on the Projects folder with icacls, then click Check my work.',state:true,check:()=>state.granted.some(g=>g[0]==='Projects'&&/interns$/i.test(g[1])&&g[2]==='(RX)'),walk:['icacls C:\\Users\\student\\Shared\\Projects /grant "CORP\\Interns:(RX)"'],explain:'/grant adds an allow ACE. Use groups, not individuals, and give least privilege.'}
   ]}}

/* ---------- LAB 22: containers ---------- */
function lab_docker(r){
  const fs=new FS('/home/student');
  const mk=(n,img,o)=>Object.assign({name:n,image:img,status:'running',priv:false,user:'app',mounts:[],ports:'',id:r.hex(12)},o);
  const C=[mk('web',`nginx:1.25`,{ports:'0.0.0.0:80->80/tcp',user:'nginx'}),mk('db','postgres:16',{ports:'5432/tcp',user:'postgres',mounts:['/var/lib/pgdata:/var/lib/postgresql/data']}),mk('ci-agent','jenkins/agent:latest',{user:'root',mounts:['/var/run/docker.sock:/var/run/docker.sock']}),mk('debug','alpine:3.19',{priv:true,user:'root'}),mk('batch','python:3.12-slim',{status:'exited'})];
  const sh=r.shuffle(C);const order=sh.slice();
  const imgs=[...new Set(C.map(c=>c.image))].map((i,k)=>({REPOSITORY:i.split(':')[0],TAG:i.split(':')[1],SIZE:`${r.int(10,400)}MB`}));
  const run=C.filter(c=>c.status==='running').length;
  return{fs,prompt:lprompt(fs),exec(a){if(a[0]!=='docker')return null;const s=a[1];
     if(s==='ps'){const all=a.includes('-a');const l=order.filter(c=>all||c.status==='running');return `CONTAINER ID   IMAGE                 STATUS     PORTS                  NAMES\n`+l.map(c=>`${padr(c.id,14)} ${padr(c.image,21)} ${padr(c.status==='running'?'Up 2h':'Exited',10)} ${padr(c.ports,22)} ${c.name}`).join('\n')}
     if(s==='images')return `REPOSITORY            TAG       SIZE\n`+imgs.map(i=>`${padr(i.REPOSITORY,21)} ${padr(i.TAG,9)} ${i.SIZE}`).join('\n');
     if(s==='inspect'){const c=C.find(x=>x.name===a[2]||x.id===a[2]);if(!c)return `Error: No such object: ${a[2]}`;return JSON.stringify([{Name:'/'+c.name,Config:{Image:c.image,User:c.user==='root'?'':c.user},HostConfig:{Privileged:c.priv,Binds:c.mounts},State:{Status:c.status}}],null,2)}
     if(s==='stop'){const c=C.find(x=>x.name===a[2]);if(!c)return `Error response from daemon: No such container: ${a[2]}`;c.status='exited';return a[2]}
     if(s==='rm'){const c=C.find(x=>x.name===a[2]);if(!c)return `Error: No such container: ${a[2]}`;if(c.status==='running')return 'Error response from daemon: cannot remove a running container. Stop it first.';c.status='removed';return a[2]}
     return 'docker: this lab supports: ps [-a], images, inspect NAME, stop NAME, rm NAME'},
   help:'docker ps [-a]   docker images   docker inspect NAME   docker stop NAME   docker rm NAME',
   tasks:[
    {deduce:true,q:'Which container runs in privileged mode? Answer with its name. (Use docker inspect.)',answers:['debug'],walk:['docker inspect debug | grep Privileged','docker inspect ci-agent | grep Privileged'],explain:'--privileged gives nearly all host capabilities and device access, so a container escape is much easier.'},
    {deduce:true,q:'Which container mounts the Docker socket (/var/run/docker.sock)? Answer with its name.',answers:['ci-agent'],walk:['docker inspect ci-agent | grep -A 2 Binds'],explain:'Access to docker.sock is effectively root on the host: the container can start any other container.'},
    {q:'How many containers are currently running?',answers:[String(run)],walk:['docker ps | grep -c Up'],explain:'docker ps shows running containers only. -a includes exited ones.'},
    {q:'Stop the debug container, then click Check my work.',state:true,check:()=>C.find(c=>c.name==='debug').status!=='running',walk:['docker stop debug'],explain:'docker stop sends SIGTERM, then SIGKILL after a timeout. Remove it with docker rm once it has stopped.'}
   ]}}
