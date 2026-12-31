import {Body,Controller,Get,Post,Req as RequestParam,Query,ConflictException} from '@nestjs/common'
import {cloud,db,audit,serial,Req,Tx} from './security'
import {ingest,parseRows,incident,notify} from './pipeline'
import {hash,redact,triggered,canMove,lifecycle,defaults} from './domain'
import {z} from 'zod'
import {simulationStatus} from './simulation'
export const id=z.uuid(),text=z.string().trim().min(1).max(500).transform(redact),severity=z.number().int().min(0).max(4)
export const filter=z.object({
 sim:z.enum(['true','false']).default('false').transform(x=>cloud||x==='true'),
 from:z.coerce.date().default(()=>new Date(Date.now()-86400000)),to:z.coerce.date().default(()=>new Date()),
 severity:z.coerce.number().int().min(0).max(4).optional(),q:z.string().max(100).default(''),
 page:z.coerce.number().int().min(1).max(10000).default(1),order:z.enum(['asc','desc']).default('desc')
})
export function page(query:unknown){
 const {sim,from,to,severity,q,page,order}=filter.parse(query)
 const created={gte:from,lte:to}
 return {sim,created,severity,q,limit:{skip:(page-1)*25,take:25,orderBy:{created:order}}}
}
export async function change<T extends {id:string}>(r:Req,action:string,fn:(tx:Tx)=>Promise<T>){
 return serial(async()=>{
 const item=await db.$transaction(async tx=>{
 const item=await fn(tx)
 await audit(tx,r.actor.id,action,item.id)
 return item
 })
 notify('sim' in item&&item.sim===true)
 return item
 })
}
export const rule=z.object({name:text,type:z.enum(Object.keys(defaults) as [string,...string[]]),threshold:z.number().int().min(1).max(10000),seconds:z.number().int().min(1).max(86400),cooldown:z.number().int().min(1).max(86400),confidence:z.number().int().min(0).max(100),active:z.boolean()}).strict()
async function assignee(tx:Tx,userId:string|null){
 if(userId)await tx.user.findFirstOrThrow({where:{id:userId,active:true,role:{in:['Administrator','SOC Analyst']}}})
}
@Controller()
export class Operations{
 @Get('events') events(@Query() query:unknown){
 const {sim,created,severity,q,limit}=page(query)
 return db.securityEvent.findMany({where:{sim,occurred:created,severity,OR:[{message:{contains:q}},{type:{contains:q}},{username:{contains:q}},{assetIdRef:{host:{contains:q}}},{id:{contains:q}}]},include:{assetIdRef:true,logSourceIdRef:true},...limit})
 }
 @Post('events') submit(@Body() body:unknown){
 const b=z.object({source:text.optional(),format:z.enum(['csv','json','text','windows']).optional(),content:z.string().max(100000).optional(),rows:z.array(z.unknown()).max(50).optional()}).strict().parse(body)
 return serial(async()=>{
 const name=b.source??'Manual'
 if(b.source)await db.logSource.findFirstOrThrow({where:{active:true,name,sim:false,kind:'application'}})
 const rows=b.format?parseRows(b.format,b.content??''):b.rows
 if(!b.rows&&Array.isArray(rows)){
 const key=hash(JSON.stringify(rows))
 return ingest(rows,false,name,key)
 }
 return ingest(rows,false,name)
 })
 }
 @Get('assets/assignees') assignees(){
 return db.user.findMany({where:{active:true,role:{in:['Administrator','SOC Analyst']}},select:{id:true,role:true},take:200})
 }
 @Get('rules') rules(){return db.detectionRule.findMany({include:{rowsDetectionRuleVersion:{orderBy:{revision:'desc'},take:30}}})}
 @Post('rules') save(@RequestParam() r:Req,@Body() body:unknown){
 const {id:key,...data}=rule.extend({id:id.optional()}).parse(body)
 return change(r,'rule.save',async tx=>{
 const revision=key?(await tx.detectionRule.findUniqueOrThrow({where:{id:key}})).revision+1:1
 const values={...data,revision,rowsDetectionRuleVersion:{create:{revision,config:JSON.stringify(data)}}}
 return key?tx.detectionRule.update({where:{id:key},data:values}):tx.detectionRule.create({data:values})
 })
 }
 @Post('rules/test') test(@Body() body:unknown){
 const b=z.object({id,type:text,count:z.number().int().nonnegative(),failures:z.number().default(0),hit:z.boolean().default(false)}).parse(body)
 return db.detectionRule.findUniqueOrThrow({where:{id:b.id}}).then(rule=>({triggered:triggered(rule,b.type,b.count,b.failures,b.hit),windowSeconds:rule.seconds}))
 }
 @Get('detections') detections(@Query() query:unknown){
 const {sim,created,limit,q}=page(query)
 return db.detectionMatch.findMany({where:{sim,created,detectionRuleIdRef:{name:{contains:q}}},include:{detectionRuleIdRef:true},...limit})
 }
 @Get('alerts') alerts(@Query() query:unknown){
 const {sim,created,severity,limit,q}=page(query)
 return db.alert.findMany({where:{sim,created,severity,OR:[{status:{contains:q}},{id:{contains:q}},{detectionMatchIdRef:{detectionRuleIdRef:{name:{contains:q}}}}]},include:{rowsAlertHistory:true,detectionMatchIdRef:{include:{securityEventIdRef:true}}},...limit})
 }
 @Post('alerts') updateAlert(@RequestParam() r:Req,@Body() body:unknown){
 const {id:key,sim,...data}=z.object({id,sim:z.boolean(),assigned:id.nullable(),suppressed:z.boolean(),status:z.enum(['New','Acknowledged','Investigating','Resolved','False Positive'])}).strict().parse(body)
 return change(r,'alert.update',async tx=>{
 await assignee(tx,data.assigned)
 return tx.alert.update({where:{id:key,sim},data:{...data,rowsAlertHistory:{create:{actor:r.actor.id,detail:JSON.stringify(data)}}}})
 })
 }
 @Get('incidents') incidents(@Query() query:unknown){
 const {sim,created,severity,limit,q}=page(query)
 return db.incident.findMany({where:{sim,created,severity,title:{contains:q}},include:{rowsIncidentAlert:{include:{alertIdRef:{include:{detectionMatchIdRef:{include:{securityEventIdRef:{include:{assetIdRef:true}}}}}}}},rowsIncidentNote:true,rowsIncidentHistory:{orderBy:{created:'asc'}}},...limit})
 }
 @Post('incidents') add(@RequestParam() r:Req,@Body() body:unknown){
 const b=z.object({sim:z.boolean(),title:text,alerts:z.array(id).min(1).max(50)}).parse(body)
 return serial(async()=>{const item=await db.$transaction(tx=>incident(tx,r.actor.id,b.sim,b.title,b.alerts));notify(b.sim);return item})
 }
 @Post('incidents/update') transition(@RequestParam() r:Req,@Body() body:unknown){
 const {id:key,sim,note,evidence,...data}=z.object({id,sim:z.boolean(),assigned:id.nullable(),status:z.enum(lifecycle),severity,summary:text,remediation:text,note:text,evidence:text.optional()}).strict().parse(body)
 return change(r,'incident.update',async tx=>{
 const old=await tx.incident.findUniqueOrThrow({where:{id:key,sim}})
 if(!canMove(old.status,data.status)||(!data.assigned&&data.status!=='Detected'))throw new ConflictException()
 await assignee(tx,data.assigned)
 return tx.incident.update({where:{id:key},data:{...data,rowsIncidentNote:{create:{actor:r.actor.id,text:note,evidence:evidence??''}},rowsIncidentHistory:{create:{actor:r.actor.id,detail:JSON.stringify({from:old.status,...data})}}}})
 })
 }
 @Get('assets') assets(@Query() query:unknown){const {sim,limit}=page(query);return db.asset.findMany({where:{sim},...limit})}
 @Post('assets') asset(@RequestParam() r:Req,@Body() body:unknown){
 const b=z.object({id,criticality:z.number().int().min(0).max(5)}).parse(body)
 return change(r,'asset.update',tx=>tx.asset.update({where:{id:b.id},data:{criticality:b.criticality}}))
 }
 @Get('dashboard') async dashboard(@Query() query:unknown){
 const {sim,created}=page(query)
 const base={sim,created},events={sim,occurred:created}
 const volume=await db.securityEvent.findMany({where:events,select:{occurred:true,logSourceIdRef:{select:{name:true}}},orderBy:{occurred:'desc'},take:5000})
 const trends=await db.alert.findMany({where:base,select:{created:true},orderBy:{created:'desc'},take:5000})
 function group(values:string[]){const map=new Map<string,number>();for(const v of values)map.set(v,(map.get(v)??0)+1);return Array.from(map,([name,value])=>({name,value}))}
 const top=await db.detectionRule.findMany({select:{name:true,_count:{select:{rowsDetectionMatch:{where:base}}}}})
 return {training:sim?await simulationStatus():undefined,metrics:{events:await db.securityEvent.count({where:events}),active:await db.alert.count({where:{...base,status:{in:['New','Acknowledged','Investigating']},suppressed:false}}),critical:await db.alert.count({where:{...base,severity:4}}),high:await db.alert.count({where:{...base,severity:3}}),open:await db.incident.count({where:{...base,status:{notIn:['Resolved','Closed']}}}),resolved:await db.incident.count({where:{...base,status:{in:['Resolved','Closed']}}}),systems:await db.asset.count({where:{sim,rowsSecurityEvent:{some:events}}}),failures:await db.securityEvent.count({where:{...events,type:'login_failed'}})},
 volume:group(volume.reverse().map(v=>v.occurred.toISOString().slice(0,13))),sources:group(volume.map(v=>v.logSourceIdRef.name)),trends:group(trends.reverse().map(t=>t.created.toISOString().slice(0,13))),
 severity:(await db.alert.groupBy({by:['severity'],where:base,_count:true})).map(a=>({name:String(a.severity),value:a._count})),
 rules:top.map(t=>({name:t.name,value:t._count.rowsDetectionMatch})).sort((a,b)=>b.value-a.value).filter(v=>v.value).slice(0,8),
 recent:await db.securityEvent.findMany({where:events,orderBy:{occurred:'desc'},take:5}),
 incidents:await db.incident.findMany({where:base,orderBy:{created:'desc'},take:5}),
 health:sim?null:await db.systemMetric.findFirst({where:{created},orderBy:{created:'desc'}}),
 collectors:cloud?[]:await db.logSource.findMany({where:{sim},include:{rowsCollectorStatus:{take:1,orderBy:{created:'desc'}}}})}
 }
}
