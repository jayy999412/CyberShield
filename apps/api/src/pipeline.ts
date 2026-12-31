import {z} from 'zod'
import {parse} from 'csv-parse/sync'
import {db,Tx,audit} from './security'
import {defaults,score,triggered,redact,fingerprint} from './domain'
import {isIP} from 'node:net'
import type {Server} from 'socket.io'
let io:Server|undefined
export function attach(server:Server){io=server}
export function notify(sim:boolean,alerts=0){
 io?.emit('change',{sim,alerts})
}
const clean=z.string().max(1500).transform(redact)
const ip=z.string().refine(v=>!v||!!isIP(v)).default('')
export const eventSchema=z.object({
 occurred:z.coerce.date().refine(d=>d.getTime()<=Date.now()+60000).optional(),
 type:z.string().regex(/^[a-z_]{2,50}$/),host:z.string().regex(/^[\w.-]{1,100}$/).default('local'),
 severity:z.coerce.number().int().min(0).max(4).default(1),src:ip,dst:ip,
 username:clean.default(''),message:clean,category:clean.default('application'),
 metadata:z.object({code:clean.optional(),component:clean.optional(),indicator:clean.optional()}).default({})
}).strict()
export function parseRows(format:string,text:string):unknown{
 if(format==='windows'){
 const rows=z.array(z.object({Id:z.number().int(),TimeCreated:z.iso.datetime({offset:true}),MachineName:z.string(),RecordId:z.coerce.string().regex(/^\d+$/)}).strict()).max(50).parse(parseRows('json',text))
 const types:Record<number,string>={4624:'login_success',4625:'login_failed',4728:'privilege_change',4732:'privilege_change',4756:'privilege_change',1102:'abnormal_auth'}
 return rows.map(r=>({occurred:r.TimeCreated,host:r.MachineName,type:types[r.Id]??'windows_event',category:'windows',severity:r.Id===4624?0:2,message:'Authorized Windows event '+r.Id,metadata:{code:r.RecordId}}))
 }
 if(format==='csv'){
 try{return parse(text,{columns:true,bom:true,skip_empty_lines:true,max_record_size:4096})}catch{throw new z.ZodError([])}
 }
 if(format==='text')return text.trim().split(/\r?\n/).map(message=>({message,type:/error/i.test(message)?'app_error':'application'}))
 try{return JSON.parse(text)}catch{throw new z.ZodError([])}
}
export async function initialize(){
 for(const [type,threshold] of Object.entries(defaults)){
 const data={type,name:type,threshold,seconds:300,cooldown:300,confidence:80,active:true,revision:1}
 if(!await db.detectionRule.findFirst({where:{OR:[{type},{name:type}]}}))await db.detectionRule.create({data:{...data,rowsDetectionRuleVersion:{create:{revision:1,config:JSON.stringify(data)}}}})
 }
}
export async function ingest(raw:unknown,sim:boolean,name:string,batch?:string,publish=true){
 const rows=z.array(eventSchema).min(1).max(50).parse(raw)
 const rules=await db.detectionRule.findMany({where:{active:true}})
 let alerts=0
 const ids:string[]=[]
 const source=await db.logSource.upsert({where:{name_sim:{name,sim}},create:{name,sim,kind:'push',active:true},update:{}})
 if(!source.active)throw new z.ZodError([])
 for(const [index,row] of rows.entries()){
 const {host,metadata,...fields}=row
 const key=fingerprint({row,sim,name,...(!row.occurred?{received:batch?batch+index:crypto.randomUUID()}:{})})
 const result=await db.$transaction(async tx=>{
 if(await tx.securityEvent.findUnique({where:{fingerprint:key}}))return null
 const asset=await tx.asset.upsert({where:{host_sim:{host,sim}},create:{host,sim,criticality:2},update:{}})
 const e=await tx.securityEvent.create({data:{...fields,metadata:JSON.stringify(metadata),fingerprint:key,occurred:row.occurred??new Date(),sim,assetId:asset.id,logSourceId:source.id,status:'processed'}})
 const values=[e.src,e.dst,metadata.indicator??'',...e.message.split(/\s+/).slice(0,80)].flatMap(v=>[v,v.toLowerCase()]).filter(Boolean)
 const hits=await tx.threatIndicator.findMany({where:{sim,value:{in:values},active:true,expires:{gt:new Date()}}})
 for(const hit of hits)await tx.indicatorMatch.create({data:{threatIndicatorId:hit.id,securityEventId:e.id,sim}})
 const history=await tx.incident.count({where:{sim,rowsIncidentAlert:{some:{alertIdRef:{detectionMatchIdRef:{securityEventIdRef:{assetId:asset.id}}}}}}})
 let countAlerts=0
 for(const rule of rules){
 if(!triggered({...rule,threshold:1},e.type,1,3,hits.length>0))continue
 const occurred={gte:new Date(+e.occurred-rule.seconds*1000),lte:e.occurred}
 const scope={assetId:asset.id,sim,occurred,...(rule.type!=='volume'&&e.type.startsWith('login_')?{username:e.username}:{})}
 const failures=rule.type==='login_recovery'?await tx.securityEvent.count({where:{...scope,type:'login_failed'}}):0
 const where={...scope,...(rule.type==='volume'?{}:rule.type==='indicator'?{rowsIndicatorMatch:{some:{}}}:{type:e.type})}
 const count=await tx.securityEvent.count({where})
 if(!triggered(rule,e.type,count,failures,hits.length>0))continue
 const related=await tx.securityEvent.findMany({where:rule.type==='login_recovery'?scope:where,select:{id:true},take:30,orderBy:{occurred:'desc'}})
 const risk=score(Math.max(e.severity,...hits.map(h=>h.severity)),rule.confidence,count,asset.criticality,related.length-1,history,hits.length>0)
 const match=await tx.detectionMatch.create({data:{securityEventId:e.id,detectionRuleId:rule.id,sim,...risk,related:JSON.stringify({ids:related.map(r=>r.id),count,failures,rule:rule.name,revision:rule.revision,seconds:rule.seconds,threshold:rule.threshold})}})
 const existing=await tx.alert.findFirst({where:{sim,detectionMatchIdRef:{detectionRuleId:rule.id,securityEventIdRef:{assetId:asset.id}},OR:[{suppressed:true},{created:{gte:new Date(Date.now()-rule.cooldown*1000)}}]}})
 if(existing)continue
 await tx.alert.create({data:{sim,detectionMatchId:match.id,status:'New',suppressed:false,severity:Math.min(4,Math.floor(risk.score/20)),rowsNotification:{create:{sim}}}})
 countAlerts++
 }
 return {id:e.id,countAlerts}
 },{timeout:10000})
 if(result){ids.push(result.id);alerts+=result.countAlerts}
 }
 await db.collectorStatus.create({data:{logSourceId:source.id,state:rows.at(-1)?.type==='collector_down'?'Interrupted':'Received',detail:String(ids.length)+' accepted'}})
 if(publish)notify(sim,alerts)
 return {ids,alerts,duplicates:rows.length-ids.length}
}
export async function incident(tx:Tx,actor:string,sim:boolean,title:string,ids:string[]){
 const alerts=await tx.alert.findMany({where:{id:{in:ids},sim}})
 if(alerts.length!==ids.length||!ids.length)throw new z.ZodError([])
 const item=await tx.incident.create({data:{title:redact(title),severity:Math.max(...alerts.map(a=>a.severity)),sim,status:'Detected',summary:'',remediation:'Review evidence and verify affected assets before action.',rowsIncidentAlert:{create:ids.map(alertId=>({alertId}))},rowsIncidentHistory:{create:{actor,detail:'Detected'}}}})
 await audit(tx,actor,'incident.create',item.id)
 return item
}
