const fs0=require('fs');const vm=require('vm');
const code=['engine.js','labs1.js','shell.js','labs2.js','labs3.js','labs4.js','labs5.js','labs6.js','registry.js'].map(f=>fs0.readFileSync(__dirname+'/src/'+f,'utf8')).join('\n')+'\n;this.LABS=LABS;this.createLab=createLab;this.runLine=runLine;this.norm=norm;this.sha256=sha256;this.md5=md5;';
const ctx={console,TextEncoder};vm.createContext(ctx);vm.runInContext(code,ctx);
const crypto=require('crypto');
for(const s of ['hello','a'.repeat(100),'']){if(ctx.sha256(s)!==crypto.createHash('sha256').update(s).digest('hex'))console.log('SHA MISMATCH',s.length);if(ctx.md5(s)!==crypto.createHash('md5').update(s).digest('hex'))console.log('MD5 MISMATCH',s.length)}
let fails=0,checked=0,skipped=0;
for(const def of ctx.LABS){for(let seed=1;seed<=30;seed++){let L;try{L=ctx.createLab(def,seed)}catch(e){console.log('BUILD FAIL',def.id,seed,e.message);fails++;break}
  for(const [ti,t] of L.tasks.entries()){if(L.fs.home)L.fs.cwd=L.fs.home;if(t.choices){if(typeof t.correct!=='number')console.log('bad choice',def.id);continue}
   if(!t.walk||!t.walk.length||t.deduce){skipped++;continue}
   L.fs.cwd=L.fs.root||L.fs.cwd;let out='';try{for(const w of t.walk){out+='\n'+ctx.runLine(L,w)}}catch(e){console.log('RUN FAIL',def.id,seed,ti,e.message);fails++;continue}
   if(t.state){checked++;if(!t.check()){console.log('STATE FAIL',def.id,seed,ti);fails++}continue}
   checked++;
   if(t.offset){const last=out.trim().split('\n').pop();if(parseInt(last)+t.offset!==+t.answers[0]){console.log('OFFSET FAIL',def.id,seed,ti,last,t.answers);fails++}continue}
   const asc=out.split('\n').filter(l=>/^\s*0x[0-9a-f]{4}:/.test(l)).map(l=>l.replace(/^\s*0x[0-9a-f]{4}:\s+(?:[0-9a-f]{2,4}\s)+\s*/,'')).join('');const o=(out+'\n'+asc).toLowerCase();const o2=o.replace(/\s+/g,'');if(!t.answers.some(a=>(o.includes(String(a).toLowerCase())||o2.includes(String(a).toLowerCase().replace(/\s+/g,''))))){console.log('ANSWER NOT IN OUTPUT',def.id,'seed',seed,'task',ti,JSON.stringify(t.answers).slice(0,80),'|',out.trim().slice(-160).replace(/\n/g,'⏎'));fails++}}}}
console.log('checked',checked,'skipped',skipped,'fails',fails);
