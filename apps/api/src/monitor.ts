import {Controller,Post,Body,Get,Query,Req as RequestParam,ForbiddenException} from '@nestjs/common'
import {cpus,freemem,totalmem,networkInterfaces,hostname,uptime,platform,release} from 'node:os'
import {statfs} from 'node:fs/promises'
import {z} from 'zod'
import {cloud,db,serial,audit,Req,roles} from './security'
import {page,text,change,severity,id} from './operations'
import {indicator} from './domain'
import {ingest,parseRows} from './pipeline'
import {controlJob,halt,status} from './jobs'
import {controlSimulation,simulationStatus,stopSimulation} from './simulation'
let live:NodeJS.Timeout|undefined
function usage(){return cpus().reduce((v,c)=>({idle:v.idle+c.times.idle,total:v.total+Object.values(c.times).reduce((a,b)=>a+b,0)}),{idle:0,total:0})}
let prior:ReturnType<typeof usage>
async function sample(){
 if(!live)return
 const cpuNow=usage()
 const cpu=100*(1-(cpuNow.idle-prior.idle)/Math.max(1,cpuNow.total-prior.total))
 prior=cpuNow
 const ram=100*(1-freemem()/totalmem()),fs=await statfs(process.cwd())
 const disk=100*(1-fs.bavail/fs.blocks)
 const start=performance.now()
 await db.$queryRaw`SELECT 1`
 const latency=performance.now()-start
 await db.systemMetric.create({data:{cpu,ram,disk,latency,uptime:uptime(),details:JSON.stringify({hostname:hostname(),platform:platform(),release:release(),interfaces:Object.entries(networkInterfaces()).map(([name,items])=>({name,addresses:items?.map(i=>i.address)}))})}})
 await ingest([{type:Math.max(cpu,ram,disk)>90?'resource_high':'resource_sample',message:'CPU '+cpu.toFixed(1)+' RAM '+ram.toFixed(1)+' disk '+disk.toFixed(1),category:'health',severity:ram>90?3:0,occurred:new Date()}],false,'Host')
}
export function stop(){halt();stopSimulation();clearInterval(live);live=undefined}
@Controller()
export class Monitor{
 @Get('monitoring') async metrics(@Query() query:unknown){
 const {sim,created,limit}=page(query)
 const training=sim?await simulationStatus():undefined
 return {jobs:sim?[]:status(),running:sim?undefined:!!live,training,metrics:sim?[]:await db.systemMetric.findMany({where:{created},...limit}),sources:cloud?[]:await db.logSource.findMany({where:{sim},include:{rowsCollectorStatus:{orderBy:{created:'desc'},take:1}}})}
 }
 @Post('monitoring') control(@RequestParam() r:Req,@Body() body:unknown){
 if(r.actor.role!==roles[0])throw new ForbiddenException()
 if(z.object({mode:z.literal('simulation')}).safeParse(body).success)return controlSimulation(r.actor.id,body)
 if(cloud)throw new ForbiddenException()
 const {mode,action,approved}=z.object({mode:z.enum(['host','integrity','events','windows','network']),action:z.enum(['start','pause','stop']),approved:z.boolean().default(false)}).parse(body)
 if(action==='start'&&!approved)throw new ForbiddenException()
 return serial(async()=>{
 await db.$transaction(tx=>audit(tx,r.actor.id,action,mode))
 if(mode!=='host')return controlJob(mode,action)

 clearInterval(live);live=undefined
 if(action==='start'){prior=usage();live=setInterval(()=>{void serial(sample).catch(()=>{clearInterval(live);live=undefined})},30000)}
 return {running:!!live}
 })
 }
 @Get('monitoring/network') async network(@Query() query:unknown){
 const {sim,created,limit}=page(query)
 const where={sim,category:'network',occurred:created}
 return {timeline:await db.securityEvent.findMany({where,...limit,include:{rowsIndicatorMatch:true,rowsDetectionMatch:{include:{rowsAlert:true}}}}),destinations:await db.securityEvent.groupBy({by:['dst'],where,_count:true}),interfaces:sim?null:(await db.systemMetric.findFirst({orderBy:{created:'desc'}}))?.details,coverage:cloud?'Synthetic network events only. No host interfaces or network counters.':'Submitted records and optional IPv4 TCP counters. Failures and retransmissions are cumulative. Endpoint inventory and packet capture unavailable.'}
 }
 @Get('collectors') sources(){return db.logSource.findMany({include:{rowsCollectorStatus:{orderBy:{created:'desc'},take:5}}})}
 @Post('collectors') source(@RequestParam() r:Req,@Body() body:unknown){
 const b=z.object({name:text,active:z.boolean()}).parse(body)
 if(['CyberShield','Manual','Host','Simulator','TCP statistics','Integrity','Inbox events','Inbox windows'].includes(b.name))throw new ForbiddenException()
 return change(r,'collector.configure',tx=>tx.logSource.upsert({where:{name_sim:{name:b.name,sim:false}},create:{...b,kind:'application',sim:false},update:{active:b.active}}))
 }
 @Get('intelligence') indicators(@Query() query:unknown){
 const {sim,limit,q}=page(query)
 return db.threatIndicator.findMany({where:{sim,value:{contains:q}},include:{rowsIndicatorMatch:{where:{sim},take:50,orderBy:{created:'desc'}}},...limit})
 }
 @Get('intelligence/legacy') legacy(@RequestParam() r:Req){
 if(r.actor.role!==roles[0])throw new ForbiddenException()
 return db.threatIndicator.findMany({where:{sim:null},take:50})
 }
 @Post('intelligence/classify') classify(@RequestParam() r:Req,@Body() body:unknown){
 if(r.actor.role!==roles[0])throw new ForbiddenException()
 const b=z.object({id,sim:z.boolean()}).strict().parse(body)
 return change(r,'indicator.classify',tx=>tx.threatIndicator.update({where:{id:b.id,sim:null},data:{sim:b.sim}}))
 }
 @Post('intelligence') add(@RequestParam() r:Req,@Body() body:unknown){
 const data=z.object({sim:z.boolean().default(false),format:z.enum(['json','csv']),content:z.string().max(100000)}).parse(body)
 if(cloud&&!data.sim)throw new ForbiddenException()
 const rows=z.array(z.object({type:z.enum(['Domain','IP','Hash','URL']),value:z.string().max(500),category:text,source:text,confidence:z.coerce.number().int().min(0).max(100),severity:z.coerce.number().pipe(severity),first:z.coerce.date(),last:z.coerce.date(),expires:z.coerce.date()}).strict().refine(v=>v.first<=v.last&&v.last<v.expires)).min(1).max(50).parse(parseRows(data.format,data.content,'indicators'))
 return serial(()=>db.$transaction(async tx=>{
 for(const row of rows){
 let value:string
 try{value=indicator(row.type,row.value)}catch{throw new z.ZodError([])}
 const item=await tx.threatIndicator.create({data:{...row,value,sim:data.sim,active:true}})
 await audit(tx,r.actor.id,'indicator.add',item.id)
 }
 return {accepted:rows.length}
 }))
 }
 @Post('intelligence/update') edit(@RequestParam() r:Req,@Body() body:unknown){
 const {id:key,sim,...data}=z.object({id,sim:z.boolean().default(false),active:z.boolean(),expires:z.coerce.date()}).strict().parse(body)
 if(cloud&&!sim)throw new ForbiddenException()
 return change(r,'indicator.edit',tx=>tx.threatIndicator.update({where:{id:key,sim},data}))
 }
}
