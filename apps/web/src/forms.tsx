import {useState} from 'react'
import {Button} from './components/ui/button'
import {levels,type Row} from './client'
type Field=string|number|boolean|string[]
type Schema=Record<string,Field>
export type Run=(path:string,body?:Row)=>Promise<void>
const roles=['Administrator','SOC Analyst','Security Viewer']
const rules=['api_burst','denial_burst','login_failed','login_recovery','abnormal_auth','privilege_change','app_error','api_request','unauthorized','file_changed','resource_high','access_denied','indicator','network_suspicious','volume']
const rule={name:'',type:rules,threshold:1,seconds:300,cooldown:300,confidence:80,active:true}
const fields:Record<string,Schema>={
 users:{email:'',password:'',role:roles},'users/update':{role:roles,active:true},
 events:{source:'',format:['json','csv','text','windows'],content:''},
 rules:rule,'rules/test':{type:[...rules,'login_success'],count:1,failures:0,hit:false},
 alerts:{status:['New','Acknowledged','Investigating','Resolved','False Positive'],assigned:'',suppressed:false},
 incidents:{title:'',alerts:''},
 'incidents/update':{assigned:'',status:['Detected','Assigned','Investigating','Containment Recommended','Remediation Recommended','Resolved','Closed'],severity:2,summary:'',note:'',evidence:'',remediation:''},
 intelligence:{format:['json','csv'],content:''},'intelligence/update':{active:true,expires:''},
 assets:{criticality:2},collectors:{name:'',active:true},settings:{days:90},'settings/prune':{confirm:''},
 reports:{kind:['Daily','Weekly','Incident','Detection','Authentication','Health','Audit','Network'],format:['JSON','CSV','Print','PDF']}
}
export function Form({path,run,label,row={},extra={}}:{path:string,run:Run,label:string,row?:Row,extra?:Row}){
 const [busy,set]=useState(false)
 const schema={...fields[path]!}
 if(path==='reports'&&extra.sim==='true'){
   schema.kind=(schema.kind as string[]).filter(kind=>kind!=='Audit')
 }
 if(path==='incidents/update'){
 const states=schema.status as string[]
 const index=states.indexOf(String(row.status))
 schema.status=states.slice(index,index+2)
 }
 return <details className="form"><summary>{label}</summary>
 <form onSubmit={async e=>{
 e.preventDefault()
 const form=e.currentTarget,values=new FormData(form)
 const body:Row={...extra}
 if(row.id)body.id=row.id
 for(const [k,v] of Object.entries(schema)){
 const raw=String(values.get(k)??'')
 if(!raw&&['source','evidence'].includes(k))continue
 body[k]=k==='alerts'?raw.split(',').map(s=>s.trim()):k==='assigned'&&!raw?null:typeof v==='number'?Number(raw):typeof v==='boolean'?values.has(k):raw
 }
 set(true);try{await run(path,body)}finally{set(false);if(path==='users')form.reset()}
 }}>
 {Object.entries(schema).map(([k,v])=>{
 const initial=String(row[k]??extra[k]??(Array.isArray(v)?v[0]:v))
 return <label key={k}>{k==='assigned'?'Assignee ID (blank to clear)':k==='alerts'?'Alert IDs, comma separated':k==='content'?'Authorized records only · max 50 per batch':k==='confirm'?'Enter PRUNE to delete old unlinked events and metrics':k}
 {Array.isArray(v)?<select name={k} defaultValue={initial}>{v.map(option=><option key={option}>{option}</option>)}</select>:
 typeof v==='boolean'?<input name={k} type="checkbox" defaultChecked={initial==='true'}/>:
 k==='content'?<textarea name={k} rows={5} required maxLength={100000}/>:k==='severity'?<select name={k} defaultValue={initial}>{levels.map((s,i)=><option value={i} key={s}>{s}</option>)}</select>:
 <input name={k} type={typeof v==='number'?'number':k==='password'||k==='email'?k:'text'} defaultValue={initial} required={!['source','assigned','evidence'].includes(k)} minLength={k==='password'?12:undefined}/>}</label>
 })}
 <Button disabled={busy}>{busy?'Working…':label}</Button>
 </form></details>
}
export function Actions({path,row,run,sim,admin,write}:{path:string,row:Row,run:Run,sim:boolean,admin:boolean,write:boolean}){
 if(!write)return null
 const shared={run,row}
 if(path==='alerts')return <><Form {...shared} path="alerts" label="Triage" extra={{sim}}/><Form run={run} path="incidents" label="Create incident" extra={{sim,alerts:row.id}}/></>
 if(path==='rules'&&admin)return <><Form {...shared} path="rules" label="Edit rule"/><Form {...shared} path="rules/test" label="Test condition"/></>
 if(path==='incidents')return <Form {...shared} path="incidents/update" label="Record investigation" extra={{sim}}/>
 if(path==='intelligence'||path==='users')return <Form {...shared} extra={path==='intelligence'?{sim}:{}} path={path+'/update'} label="Edit"/>
 if(path==='assets'&&admin)return <Form {...shared} path="assets" label="Set criticality"/>
 return null
}
