import {ConflictException} from '@nestjs/common'
import {randomUUID} from 'node:crypto'
import {z} from 'zod'
import {audit,db,serial} from './security'
import {incident,ingest,notify} from './pipeline'

const scenarios = {
  login_success: ['Normal authentication activity', 'authentication', 0, 1],
  login_failed: ['Repeated failed login records', 'authentication', 3, 5],
  abnormal_auth: ['Suspicious authentication records', 'authentication', 3, 1],
  unauthorized: ['Unauthorized API access records', 'api', 3, 4],
  resource_high: ['High resource utilization records', 'health', 3, 2],
  file_changed: ['File integrity change records', 'integrity', 3, 1],
  collector_down: ['Collector interruption records', 'health', 3, 1],
  network_suspicious: ['Suspicious network records', 'network', 3, 1]
} as const
type Scenario = keyof typeof scenarios
const keys = Object.keys(scenarios) as Scenario[]
const choices = keys.map(id => ({id,label:scenarios[id][0],size:scenarios[id][3]}))
const command = z.object({
  mode:z.literal('simulation'),approved:z.boolean().optional(),
  action:z.enum(['start','pause','resume','stop','sample']),
  scenario:z.enum(['mixed',...keys]).optional(),
  seconds:z.number().int().min(3).max(300).optional()
}).strict()

let state:'running'|'paused'|'stopped'='stopped'
let selected:Scenario|'mixed'='mixed'
let seconds=5
let step=0
let timer:NodeJS.Timeout|undefined
let generation=0
let error=''

export async function simulationStatus(){
  const generated=await db.securityEvent.count({where:{sim:true,logSourceIdRef:{name:'Simulator',sim:true}}})
  return {state,generated,seconds,scenario:selected,step,choices,error}
}
export function stopSimulation(){
  generation++
  clearTimeout(timer)
  timer=undefined
  state='stopped'
  step=0
}
async function synthetic(actor:string){
  const type=selected==='mixed'?keys[step%keys.length]!:selected
  const [label,category,severity,size]=scenarios[type]
  const batch=randomUUID()
  const end=Date.now()
  const rows=Array.from({length:size},(_,i)=>({
    type,host:'training-node',category,severity,username:'training-user',
    src:'192.0.2.11',dst:'198.51.100.9',metadata:{code:batch},
    message:'SIMULATION · '+label+' '+(i+1)+'/'+size,
    occurred:new Date(end-size+1+i)
  }))
  const {ids,alerts}=await ingest(rows,true,'Simulator',undefined,false)
  step++
  if(type==='collector_down'){
    const alert=await db.alert.findFirst({where:{sim:true,detectionMatchIdRef:{securityEventId:{in:ids}}}})
    if(alert)await db.$transaction(tx=>incident(tx,actor,true,'Simulation · Interrupted collector',[alert.id]))
  }
  notify(true,alerts)
}
function fail(){
  stopSimulation()
  error='Generation stopped. Check the event pipeline before restarting.'
  notify(true)
}
// One timeout after each completed batch. Ignore queued work from older runs.
function schedule(actor:string,run:number){
  if(run!==generation||state!=='running')return
  timer=setTimeout(()=>{
    void serial(async()=>{
      if(run!==generation||state!=='running')return
      await synthetic(actor)
      schedule(actor,run)
    }).catch(()=>{if(run===generation)fail()})
  },seconds*1000)
  timer.unref()
}
export function controlSimulation(actor:string,body:unknown){
  const input=command.parse(body)
  return serial(async()=>{
    const {action}=input
    if((action==='resume'&&state!=='paused')||(action==='pause'&&state!=='running')||
       (action==='start'&&state==='running')||(action==='sample'&&state==='running')){
      throw new ConflictException()
    }
    const next=input.scenario??selected
    const interval=input.seconds??seconds
    await db.$transaction(tx=>audit(tx,actor,action,'simulation','OK',JSON.stringify({scenario:next,seconds:interval})))
    error=''
    if(action==='stop')stopSimulation()
    else if(action==='pause'){
      generation++
      clearTimeout(timer)
      state='paused'
    }else{
      if(next!==selected||action==='start')step=0
      selected=next
      seconds=interval
      if(action!=='sample')state='running'
      const run=++generation
      try{
        if(action!=='resume')await synthetic(actor)
        schedule(actor,run)
      }catch(e){fail();throw e}
    }
    if(['resume','pause','stop'].includes(action))notify(true)
    return simulationStatus()
  })
}
