import {resolve} from 'node:path'
import {createHash} from 'node:crypto'
import {serial} from './security'
import {ingest,parseRows,notify} from './pipeline'
import {diff,snapshot,counters,readApproved,Baseline} from './passive'
export type Job='integrity'|'network'|'events'|'windows'
const root=resolve(__dirname,'../../..')
type Handle={timer?:NodeJS.Timeout,busy:boolean,state:string,updated:string,baseline?:Baseline,last?:string}
const jobs=new Map<Job,Handle>()
export function status(){
 return [...jobs].map(([mode,h])=>({mode,running:!!h.timer,state:h.state,updated:h.updated}))
}
export function halt(){
 for(const h of jobs.values())clearInterval(h.timer)
 jobs.clear()
}
async function poll(mode:Job,h:Handle){
 if(!h.timer||jobs.get(mode)!==h)return
 if(mode==='integrity'){
 const current=await snapshot(root)
 const changed=h.baseline?diff(h.baseline,current):[]
 if(changed.length)await ingest(changed,false,'Integrity')
 h.baseline=current
 h.state=changed.length+' changes across '+current.size+' present files'
 }else if(mode==='network'){
 await ingest([await counters()],false,'TCP statistics')
 h.state='Sample received'
 }else{
 const input=await readApproved(root,'data/inbox/'+mode+'.json')
 if(!input){h.state='Waiting for export';return}
 const digest=createHash('sha256').update(input).digest('hex')
 if(h.last===digest){h.state='No new export';return}
 const rows=parseRows(mode==='windows'?'windows':'json',input)
 const result=await ingest(rows,false,'Inbox '+mode,digest)
 h.last=digest
 h.state=result.ids.length+' accepted, '+result.duplicates+' duplicate'
 }
}
export function controlJob(mode:Job,action:string){
 const h:Handle=jobs.get(mode)??{busy:false,state:'Stopped',updated:''}
 clearInterval(h.timer)
 h.timer=undefined
 h.updated=new Date().toISOString()
 h.state=action==='pause'?'Paused':action==='stop'?'Stopped':'Awaiting first sample'
 if(action==='stop'){h.baseline=undefined;h.last=undefined}
 jobs.set(mode,h)
 if(action==='start'){
 h.timer=setInterval(()=>{
 if(h.busy)return
 h.busy=true
 void serial(async()=>{
 try{await poll(mode,h)}
 catch{
 clearInterval(h.timer);h.timer=undefined;h.state='Stopped after collection error'
 await ingest([{type:'collector_down',severity:3,category:'health',message:mode+' collector interrupted'}],false,'CyberShield')
 }
 }).catch(()=>{h.state='Sample deferred or error recording interruption'}).finally(()=>{
 h.updated=new Date().toISOString();h.busy=false;notify(false)
 })
 },30000)
 }
 notify(false)
 return status()
}
