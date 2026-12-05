// Starts an isolated backend and an actual export agent. Usage: node directory-smoke.mjs rust|worker
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
const root=fileURLToPath(new URL('../../',import.meta.url));
const kind=process.argv[2]; assert.ok(['rust','worker'].includes(kind));
const dir=await mkdtemp(join(tmpdir(),'ft-export-')), suffix=process.platform==='win32'?'.exe':'';
const socket=createServer().listen(0,'127.0.0.1'); await once(socket,'listening'); const port=socket.address().port; await new Promise(done=>socket.close(done));
const base=`http://127.0.0.1:${port}`, children=[];
function start(bin,args,opts={}) { const child=spawn(bin,args,{cwd:root,stdio:'ignore',...opts}); children.push(child);return child; }
async function call(path,token,body,method='POST') {
  const res=await fetch(base+'/api/platform/v1'+path,{method,headers:{'content-type':'application/json',...(token?{authorization:`Bearer ${token}`}:{})},body:body===undefined?undefined:JSON.stringify(body)});
  return {status:res.status,data:await res.json()};
}
async function ok(...args){const r=await call(...args);assert.ok(r.status<300,`${args[0]}: ${r.status} ${r.data.error?.code}`);return r.data;}
async function wait(fn){for(let i=0;i<80;i++){const r=await fn();if(r)return r;await delay(200);}throw Error('timed out');}
try {
  const agent=join(dir,'agent'+suffix); execFileSync('go',['build','-o',agent,'platform/client/directory-agent/main.go'],{cwd:root});
  if(kind==='worker') start(process.execPath,['--import','tsx','src/node-server.ts'],{cwd:join(root,'platform/worker'),env:{...process.env,PORT:String(port)}});
  else {const buildDir=resolve(root,process.env.CARGO_TARGET_DIR??'target/platform');execFileSync('cargo',['build','--offline','-p','fasttier-platform-server','--target-dir',buildDir],{cwd:root,stdio:'inherit'});start(join(buildDir,'debug','fasttier-platform-server'+suffix),['--listen',`127.0.0.1:${port}`,'--database',':memory:']);}
  await wait(async()=>{try{return (await call('/health',null,undefined,'GET')).status===200;}catch{return false;}});
  const register=async(username)=>(await ok('/auth/register',null,{username,password:'example-test-only'})).token;
  const admin=await register('export-owner'), other=await register('export-outsider');
  const org=(await ok('/orgs',admin,{slug:'dir-smoke',name:'Directory smoke'})).id;
  const key=(await ok(`/orgs/${org}/join-keys`,admin,{label:'export',max_uses:2})).key;
  const enroll=name=>ok('/control/v2/enroll',null,{kind:'node',method:'join_key',join_key:key,name});
  const node=await enroll('export'), peer=await enroll('peer');
  const browse=`/orgs/${org}/nodes/${node.device_id}/directory`;
  assert.equal((await call(browse,admin,{path:''})).status,409);
  const exp=join(dir,'export'),state=join(dir,'state.json');await mkdir(exp);await mkdir(join(exp,'sub'));await writeFile(join(exp,'sub','visible.txt'),'private content');await writeFile(state,JSON.stringify({...node,org_id:org,control_url:base}));
  start(agent,['-enable','-root',exp,'-state',state]);
  assert.equal((await call(browse,other,{path:''})).status,403);assert.equal((await call(browse,admin,{path:'../'})).status,400);
  const id=await wait(async()=>{const r=await call(browse,admin,{path:'sub'});if(r.status===409)return null;assert.equal(r.status,201);return r.data.id;});
  assert.equal((await call('/control/v2/directory/results/'+id,peer.device_token,{entries:[],truncated:false,denied:false})).status,404);
  const result=await wait(async()=>(await ok(browse+'/'+id,admin,undefined,'GET')).result);
  assert.deepEqual(result,{entries:[{name:'visible.txt',kind:'file'}],truncated:false,denied:false});console.log(`${kind}: actual node listed sub/visible.txt; opt-in, path and authorization checks passed`);
} finally {
  for(const child of children.reverse()) if(child.exitCode===null && child.signalCode===null){const closed=once(child,'exit');child.kill();await closed;}
  await rm(dir,{recursive:true,force:true,maxRetries:4});
}
