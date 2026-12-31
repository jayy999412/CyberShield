import {Controller,Get,Post,Req as RequestParam,Body,Query,ForbiddenException} from '@nestjs/common'
import {z} from 'zod'
import {filter,page,change} from './operations'
import {cloud,audit,db,serial,Req,roles} from './security'
import {csv,hash} from './domain'
@Controller()
export class Admin{
 @Get('audit') list(@Query() query:unknown){
 const {created,limit,q}=page(query)
 return db.auditLog.findMany({where:{created,action:{contains:q}},...limit})
 }
 @Get('audit/verify') async verify(){
 let previous='root',checked=0
 for(;;){
 const rows=await db.auditLog.findMany({orderBy:{created:'asc'},skip:checked,take:200})
 for(const row of rows){
 const {actor,action,resource,result,metadata,created}=row
 if(previous!==row.previous||row.digest!==hash(JSON.stringify({actor,action,resource,result,metadata,previous,created})))return {valid:false,checked}
 previous=row.digest;checked++
 }
 if(rows.length<200)return {valid:true,checked,limitation:'Local chain only. Tail deletion or database rewrite may go undetected.'}
 }
 }
 @Get('settings') settings(){return db.systemSetting.findMany()}
 @Post('settings') settingsUpdate(@RequestParam() r:Req,@Body() body:unknown){
 const value=String(z.object({days:z.number().int().min(7).max(3650)}).parse(body).days)
 const key='retentionDays'
 return change(r,'settings.retention',tx=>tx.systemSetting.upsert({where:{key},create:{key,value},update:{value}}))
 }
 @Post('settings/prune') prune(@RequestParam() r:Req,@Body() body:unknown){
 z.object({confirm:z.literal('PRUNE')}).parse(body)
 return serial(()=>db.$transaction(async tx=>{
 const days=Number((await tx.systemSetting.findUniqueOrThrow({where:{key:'retentionDays'}})).value)
 const created={lt:new Date(Date.now()-days*86400000)}
 const events=await tx.securityEvent.deleteMany({where:{created,...(cloud?{sim:true}:{}),rowsDetectionMatch:{none:{}},rowsIndicatorMatch:{none:{}}}})
 const metrics=cloud?{count:0}:await tx.systemMetric.deleteMany({where:{created}})
 await audit(tx,r.actor.id,'retention.prune','storage','OK',JSON.stringify({events,metrics}))
 return {events,metrics}
 }))
 }
 @Get('reports') listReports(@RequestParam() r:Req,@Query() query:unknown){
 const {sim,limit}=page(query)
 return db.report.findMany({where:{sim,actor:r.actor.id},...limit})
 }
 @Post('reports') async report(@RequestParam() r:Req,@Body() body:unknown){
 const b=filter.extend({kind:z.enum(['Daily','Weekly','Incident','Detection','Authentication','Health','Audit','Network']),format:z.enum(['CSV','JSON','Print','PDF'])}).parse(body)
 const {kind,format,sim,severity,to}=b
 if(kind==='Audit'&&(sim||r.actor.role!==roles[0]))throw new ForbiddenException()
 const created={gte:['Daily','Weekly'].includes(kind)?new Date(+to-(kind==='Daily'?1:7)*86400000):b.from,lte:to}
 const base={sim,created},limit={take:500,orderBy:{created:'desc' as const}}
 const incidents=await db.incident.findMany({where:{...base,severity},include:{rowsIncidentHistory:true,rowsIncidentNote:true,rowsIncidentAlert:true},...limit})
 const rows=kind==='Incident'?incidents:
 kind==='Audit'?await db.auditLog.findMany({where:{created},...limit}):
 kind==='Health'?sim?await db.securityEvent.findMany({where:{sim:true,occurred:created,category:'health',severity},...limit}):await db.systemMetric.findMany({where:{created},...limit}):
 kind==='Detection'?await db.detectionMatch.findMany({where:{...base,securityEventIdRef:{severity}},...limit}):
 await db.securityEvent.findMany({where:{sim,occurred:created,severity,category:kind==='Network'?'network':undefined,type:kind==='Authentication'?{in:['login_failed','login_success']}:undefined},...limit})
 const trends:Record<string,number>={}
 for(const row of rows){const day=row.created.toISOString().slice(0,10);trends[day]=(trends[day]??0)+1}
 const health=kind==='Health'&&sim?{
   source:'Synthetic event records only. No host telemetry.',
   resourceWarnings:rows.filter(row=>'type' in row&&row.type==='resource_high').length,
   interruptions:rows.filter(row=>'type' in row&&row.type==='collector_down').length
 }:undefined
 const summary={kind,...(health?{health}:{}),scope:sim?'SIMULATION':'LIVE',range:created,records:rows.length,incidents:incidents.length,trends,executive:rows.length+' records and '+incidents.length+' incidents in this sample.',recommendation:incidents.length?'Review open incidents and corroborate evidence before intervention.':'Verify collector coverage and review high-risk matches.',coverage:'Newest 500 per section. Trends by ingestion date. Severity applies to events and incidents. Missing records do not establish safety.'}
 await change(r,'report.export',tx=>tx.report.create({data:{actor:r.actor.id,kind,format,sim,filters:JSON.stringify({created,severity})}}))
 return format==='CSV'?{csv:csv([summary,...rows,...(kind==='Incident'?[]:incidents)])}:{summary,rows,incidents}
 }
}
