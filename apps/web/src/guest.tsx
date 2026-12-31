import {useEffect,useState} from 'react'
import {ShieldCheck} from 'lucide-react'
import {Button} from './components/ui/button'
import {host} from './client'

type Case={id:string,asset:string,ip:string,rule:string,risk:number,count:number,event:string,alert:string,incident:string,action:string}
type Snapshot={expires:number,cases:Case[]}
export async function explore():Promise<Snapshot>{
 const start=await fetch(host+'/api/v1/guest/session',{method:'POST',credentials:'omit',headers:{'Content-Type':'application/json','X-CyberShield':'1'},body:'{}'})
 if(!start.ok)throw Error(start.status===429?'Demo is busy. Retry in one minute.':'Demo unavailable. Please retry.')
 const {ticket,expires}=await start.json()
 const response=await fetch(host+'/api/v1/guest/snapshot',{credentials:'omit',headers:{Authorization:'Bearer '+ticket}})
 if(!response.ok)throw Error('Unable to load the demo. Try again shortly.')
 const data=await response.json()
 if(data.synthetic!==true||!Array.isArray(data.cases))throw Error('Demo unavailable.')
 return {expires,cases:data.cases}
}
const tabs=['Dashboard','Security events','Threats','Alerts','Incidents','Reports'] as const
type Tab=typeof tabs[number]
function severity(n:number){return n>=80?'Critical':n>=60?'High':'Medium'}
export function GuestView({snapshot,exit}:{snapshot:Snapshot,exit:()=>void}){
 const [tab,select]=useState<Tab>('Dashboard')
 const [filter,setFilter]=useState('All')
 useEffect(()=>{
  const timer=setTimeout(exit,Math.max(0,snapshot.expires-Date.now()))
  return ()=>clearTimeout(timer)
 },[snapshot,exit])
 const cases=snapshot.cases.filter(c=>filter==='All'||severity(c.risk)===filter)
 const total=cases.reduce((sum,c)=>sum+c.count,0)
 const open=cases.filter(c=>c.incident!=='Closed').length
 const active=cases.filter(c=>c.alert!=='Resolved').length
 return <div className="shell guest"><main className="min-w-0">
 <div className="flex flex-wrap items-center gap-3"><ShieldCheck className="text-teal-300"/><strong>CyberShield</strong>
 <Button variant="outline" className="ml-auto" onClick={exit}>Exit demo</Button></div>
 <p className="my-4 text-teal-300">Guest demo · Read-only · Synthetic data · 10-minute session</p>
 <nav aria-label="Demo sections" className="flex flex-wrap gap-2">{tabs.map(t=><Button key={t} aria-pressed={tab===t} variant={tab===t?'default':'outline'} onClick={()=>select(t)}>{t}</Button>)}</nav>
 <div className="my-5 flex flex-wrap items-center justify-between gap-2"><h1>{tab}</h1>
 <label>Severity <select value={filter} onChange={e=>setFilter(e.target.value)}>{['All','Critical','High','Medium'].map(x=><option key={x}>{x}</option>)}</select></label></div>
 {tab==='Dashboard'&&<div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
 {([['Security events',total],['Threats',cases.length],['Alerts',active],['Incidents',open]] as const).map(([key,n])=>
 <button className="rounded-xl border border-slate-700 bg-slate-900 p-3 text-left" key={key} onClick={()=>select(key)}><strong className="block text-3xl text-teal-300">{n}</strong>{key==='Alerts'?'Active alerts':key==='Incidents'?'Open incidents':key}</button>)}</div>}
 {tab==='Reports'&&<article><h2>Investigation summary</h2><p>{total} synthetic events triggered {cases.length} rules. {active} alerts remain active and {open} investigations are open.</p><p>Scope: selected severity in the training snapshot. Scores are heuristics.</p></article>}
 {tab==='Security events'?cases.flatMap(c=>Array.from({length:c.count},(_,i)=><article key={c.id+i}><strong>{c.event}</strong> · {c.asset}<p>{c.ip} · Event {i+1} of {c.count} · {c.id}</p></article>)):
 cases.map(c=><article key={c.id}>
 <div className="flex flex-wrap items-center justify-between gap-2"><strong>{tab==='Incidents'?c.id+' · ':''}{c.rule}</strong><span className={c.risk>=80?'text-rose-300':c.risk>=60?'text-orange-300':'text-yellow-200'}>{severity(c.risk)} · {c.risk}/100</span></div>
 <p>{c.asset} · {c.count} events · {c.ip}</p>
 {(tab==='Dashboard'||tab==='Threats')&&<progress className="w-full accent-teal-400" aria-label={c.rule+' risk'} max={100} value={c.risk}/>}
 {tab==='Alerts'&&<p>Alert status · {c.alert}</p>}
 {(tab==='Incidents'||tab==='Reports')&&<p>{c.incident} · {c.action}</p>}
 <details><summary className="cursor-pointer text-teal-300">Investigation details</summary><p>{c.event} → {c.rule} → {c.alert} → {c.id} ({c.incident})</p><p>{c.action}</p></details>
 </article>)}
 </main></div>
}
