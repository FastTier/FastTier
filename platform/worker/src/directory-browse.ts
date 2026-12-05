import type { Hono, Context } from 'hono';
import type { Vars } from './app';
type E = {Variables: Vars};
import { bodyLimit } from 'hono/body-limit';
import { one, exec, type D1Like } from './db';
const bytes = (s: string) => new TextEncoder().encode(s).length;
const name = (s: unknown): s is string => typeof s === 'string' && bytes(s) > 0 && bytes(s) <= 128 && s !== '.' && s !== '..' && !/[. ]$|[\p{Cc}/\\:*?"<>|]/u.test(s);
export function directoryBrowse(api: Hono<E>, db: D1Like, now: () => number, userId: (c: Context<E>) => string, authenticate: (c: Context<E>) => Promise<{kind:string;device:any}>) {
  const base = '/orgs/:org/nodes/:node/directory';
  const control = '/control/v2/directory';
  const manager = async (org:string, uid:string) => !!await one(db,"SELECT 1 FROM org_members WHERE org_id=? AND user_id=? AND role IN ('owner','admin') AND status='active'", org, uid);
  const err = (code:string) => ({error:{code,message:code}});
  api.post(base, bodyLimit({maxSize:4096}), async c => {
    const {org,node} = c.req.param(), uid=userId(c), at=now();
    if (!await manager(org,uid)) return c.json(err('forbidden'),403);
    const path=(await c.req.json().catch(()=>null))?.path;
    if (typeof path !== 'string' || bytes(path)>512 || (path && (path.split('/').length>8 || !path.split('/').every(name)))) return c.json(err('invalid_path'),400);
    const id=crypto.randomUUID();
    const r=await exec(db,"UPDATE directory_exports SET requester=?,request_id=?,relative_path=?,expires_at=?,result=NULL WHERE node_id=? AND available_until>? AND (expires_at IS NULL OR expires_at<=? OR result IS NOT NULL) AND EXISTS(SELECT 1 FROM nodes WHERE id=? AND org_id=? AND status='active')",uid,id,path,at+45,node,at,at,node,org);
    return r.meta.changes ? c.json({id},201) : c.json(err('export_unavailable_or_busy'),409);
  });
  api.get(`${base}/:id`, async c => {
    const {org,node,id}=c.req.param(), uid=userId(c), at=now();
    if (!await manager(org,uid)) return c.json(err('forbidden'),403);
    const row=await one(db,'SELECT result FROM authorized_directory_exports WHERE node_id=? AND org_id=? AND requester=? AND request_id=? AND expires_at>? AND available_until>?',node,org,uid,id,at,at);
    return row ? c.json({result:row.result ? JSON.parse(row.result):null}) : c.json(err('request_not_found'),404);
  });
  api.post(`${control}/poll`, async c => {
    const {kind,device}=await authenticate(c), at=now();
    if (kind!=='node' || device.status!=='active') return c.json(err('device_disabled'),403);
    await exec(db,'INSERT INTO directory_exports(node_id,available_until) VALUES(?,?) ON CONFLICT(node_id) DO UPDATE SET available_until=excluded.available_until',device.id,at+15);
    await exec(db,'UPDATE directory_exports SET request_id=NULL,requester=NULL,relative_path=NULL,result=NULL,expires_at=NULL WHERE node_id=? AND expires_at<=?',device.id,at);
    const request=await one(db,'SELECT request_id AS id,relative_path AS path,expires_at,node_id,org_id FROM authorized_directory_exports WHERE node_id=? AND expires_at>? AND result IS NULL',device.id,at);
    return c.json({request});
  });
  api.post(`${control}/results/:id`,bodyLimit({maxSize:32768}),async c=>{
    const {kind,device}=await authenticate(c), at=now();
    if (kind!=='node' || device.status!=='active') return c.json(err('device_disabled'),403);
    const r=await c.req.json().catch(()=>null);
    if(!r || Object.keys(r).length!==3 || typeof r.truncated!=='boolean' || typeof r.denied!=='boolean' || !Array.isArray(r.entries) || r.entries.length>100 || !r.entries.every((e:any)=>e && Object.keys(e).length===2 && name(e.name) && ['file','dir'].includes(e.kind))) return c.json(err('invalid_result'),400);
    const changed=await exec(db,'UPDATE directory_exports SET result=? WHERE node_id=? AND request_id=? AND result IS NULL AND expires_at>? AND available_until>? AND node_id IN (SELECT node_id FROM authorized_directory_exports)',JSON.stringify(r),device.id,c.req.param('id'),at,at);
    return changed.meta.changes ? c.json({ok:true}) : c.json(err('request_not_found'),404);
  });
}
