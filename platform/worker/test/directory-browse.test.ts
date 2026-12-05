import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { createApp } from '../src/app';
import { exec } from '../src/db';
import { createTestD1 } from './d1-shim';
import { domain } from './helpers';

describe('read-only export authorization', () => {
  it('binds requests and results to a live node, organization and active requesting manager', async () => {
    const db=createTestD1(); let now=1000;
    const app=createApp({db, domain, now:()=>now, backend:'worker'});
    const hash=(s:string)=>createHash('sha256').update(s).digest('hex');
    for (const id of ['owner','member','external','manager']) {
      await exec(db,'INSERT INTO users(id,created_at) VALUES(?,0)',id);
      await exec(db,'INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,9999,0)',hash(id),id);
    }
    for(const org of ['org','other']) await exec(db,'INSERT INTO organizations(id,slug,name,created_at) VALUES(?,?,?,0)',org,org,org);
    for(const [id,org,role] of [['owner','org','owner'],['member','org','member'],['external','other','owner'],['manager','org','owner']]) await exec(db,'INSERT INTO org_members(org_id,user_id,role,created_at) VALUES(?,?,?,0)',org,id,role);
    for(const id of ['node','peer']) await exec(db,"INSERT INTO nodes(id,org_id,name,token_hash,created_at) VALUES(?,'org',?,?,0)",id,id,hash(id));
    const call=(token:string,path:string,data?:unknown,method='POST')=>app.request('/api/platform/v1'+path,{method,headers:{authorization:`Bearer ${token}`,'content-type':'application/json'},body:data===undefined?undefined:JSON.stringify(data)});
    const base='/orgs/org/nodes/node/directory', ctl='/control/v2/directory', root={path:''};
    expect((await call('owner',base,root)).status).toBe(409);
    expect((await call('node',ctl+'/poll')).status).toBe(200);
    for(const token of ['member','external']) expect((await call(token,base,root)).status).toBe(403);
    expect((await call('external','/orgs/other/nodes/node/directory',root)).status).toBe(409);
    for(const path of ['../secrets','/tmp','C:/','a\\b','a//b']) expect((await call('owner',base,{path})).status).toBe(400);
    const response=await call('owner',base,root);expect(response.status).toBe(201);const {id}=await response.json() as {id:string};
    expect((await call('owner',base,root)).status).toBe(409);
    const poll=async(token:string)=>(await (await call(token,ctl+'/poll')).json() as any).request;
    expect(await poll('peer')).toBeNull(); expect((await poll('node')).id).toBe(id);
    const result={entries:[{name:'ok',kind:'dir'}],truncated:false,denied:false};
    const put=(token:string,r:unknown)=>call(token,ctl+'/results/'+id,r);
    expect((await put('peer',result)).status).toBe(404);
    expect((await put('node',{...result,entries:Array(101).fill(result.entries[0])})).status).toBe(400);
    await exec(db,"UPDATE org_members SET role='member' WHERE user_id='owner'");
    expect(await poll('node')).toBeNull();expect((await put('node',result)).status).toBe(404);
    await exec(db,"UPDATE org_members SET role='owner' WHERE user_id='owner'");
    expect((await put('node',result)).status).toBe(200);expect((await put('node',result)).status).toBe(404);
    const get=(token:string)=>call(token,base+'/'+id,undefined,'GET');expect((await get('manager')).status).toBe(404);expect(await (await get('owner')).json()).toEqual({result});
    now+=46;expect((await get('owner')).status).toBe(404);expect(await poll('node')).toBeNull();
  });
});
