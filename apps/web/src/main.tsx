import {GuestView,explore} from './guest'
import {useEffect,useState} from 'react'
import {createRoot} from 'react-dom/client'
import {BrowserRouter,NavLink,useLocation,Navigate} from 'react-router-dom'
import {QueryClient,QueryClientProvider,useQuery} from '@tanstack/react-query'
import {ShieldCheck,LayoutDashboard,Activity,ScanEye,Bell,Folder,Monitor,Network,Globe,Workflow,FileText,ListChecks,Users,Settings,Menu} from 'lucide-react'
import {io} from 'socket.io-client'
import {demo,api,host,levels,save,setToken,token,type Row} from './client'
import {Input} from '@/components/ui/input'
import {SimulationPanel,type Training} from './simulation'
import {reportPdf} from './pdf'
import {Button} from './components/ui/button'
import {Form,type Run} from './forms'
import {Table} from './views'
import {lazy,Suspense} from 'react'
const Charts=lazy(()=>import('./overview'))
function Overview({data}:{data:Row}){
 return <Suspense fallback={<p role="status">Loading charts…</p>}><Charts data={data}/></Suspense>
}
import './style.css'
const pages=[
 ['dashboard','Overview',LayoutDashboard],['events','Live Security Events',Activity],['detections','Threat Detection',ScanEye],['alerts','Security Alerts',Bell],['incidents','Incident Management',Folder],['monitoring','System Monitoring',Monitor],['monitoring/network','Network Monitoring',Network],['intelligence','Threat Intelligence',Globe],['rules','Detection Rules',Workflow],['reports','Security Reports',FileText],['audit','Audit Logs',ListChecks],['users','User Management',Users],['settings','Settings',Settings]
] as const
const client=new QueryClient({defaultOptions:{queries:{retry:false,refetchOnWindowFocus:false}}})
type User={email:string,role:string,sid:string}
function Root(){
 const [guest,setGuest]=useState<Awaited<ReturnType<typeof explore>>>()
 const [busy,setBusy]=useState(false)
 async function visit(){
  setBusy(true);message('')
  try{setGuest(await explore())}catch(err){message(String(err))}finally{setBusy(false)}
 }
 const [user,setUser]=useState<User>(),[setup,setSetup]=useState(false),[error,message]=useState(''),[ready,setReady]=useState(false)
 async function enter(path:string,body:Row){
 const {access}=await api<{access:string}>(path,body)
 setToken(access);setUser(await api<User>('auth/me'));message('')
 }
 function exit(){setToken('');client.clear();setUser(undefined)}
 useEffect(()=>{void enter('auth/refresh',{}).catch(exit).finally(()=>setReady(true))},[])
 useEffect(()=>{if(!user)return
 const timer=setTimeout(()=>void enter('auth/refresh',{}).catch(exit),480000)
 return ()=>clearTimeout(timer)},[user])
 if(!ready)return <p>Connecting…</p>
 if(guest)return <GuestView snapshot={guest} exit={()=>setGuest(undefined)}/>
 if(user)return <Console user={user} exit={exit}/>
 return <main className="login"><article><ShieldCheck size={42}/><h1>CyberShield</h1><p>{setup?'First administrator':'Security operations · Sign in'}</p>
 {!setup&&<div className="my-4"><Button className="w-full" type="button" disabled={busy} onClick={visit}>{busy?'Opening demo...':'Explore Live Demo'}</Button><p className="text-center text-sm">Read-only synthetic data. No account needed.</p></div>}
 <form onSubmit={async e=>{e.preventDefault();if(busy)return;const body=Object.fromEntries(new FormData(e.currentTarget))
 try{if(setup){await api('auth/setup',body);setSetup(false);await enter('auth/login',{email:body.email,password:body.password})}else await enter('auth/login',body)}catch(err){message(String(err))}}}>
 <label>Email<Input name="email" autoComplete="username" type="email" required/></label><label>Password<Input name="password" autoComplete={setup?"new-password":"current-password"} type="password" minLength={12} required/></label>
 {setup&&<label>{demo?'Administrator setup code':'Local setup code'}<Input type="password" name="code" required/></label>}
 <Button>{setup?'Create administrator':'Sign in'}</Button></form><p role="status">{error}</p><button onClick={()=>setSetup(!setup)}>{setup?'Return to login':'First run setup'}</button></article></main>
}
function Assets({run,sim}:{run:Run,sim:boolean}){
 const {data}=useQuery({queryKey:['assets',sim],queryFn:()=>api<Row[]>('assets?sim='+sim)})
 return <><h2>Assets</h2><Table rows={data??[]} path="assets" admin write sim={sim} run={run}/></>
}
function Console({user,exit}:{user:User,exit:()=>void}){
 const path=useLocation().pathname.slice(1)
 const [sim,scope]=useState(demo),[q,search]=useState(''),[days,range]=useState(1),[severity,level]=useState(''),[page,turn]=useState(1),[order,sort]=useState('desc'),[msg,message]=useState(''),[menu,toggle]=useState(false),[online,connect]=useState(false),[result,show]=useState(''),[light,theme]=useState(false)
 const admin=user.role==='Administrator',write=user.role!=='Security Viewer'
 const nav=pages.filter(([key])=>admin||!['audit','users','settings'].includes(key))
 const current=nav.find(([key])=>key===path)
 function filters(){return {sim:String(sim),q,page:String(page),order,from:new Date(Date.now()-days*86400000).toISOString(),...(severity?{severity}:{})}}
 const query=useQuery({queryKey:[path,sim,q,page,days,severity,order],queryFn:()=>api<Row[]|Row>(path+'?'+new URLSearchParams(filters())),enabled:!!current,refetchInterval:sim&&!online?10000:60000})
 useEffect(()=>{turn(1);search('');level('');show('');message('')},[path,sim])
 useEffect(()=>{
 const s=io(host,{auth:{token},transports:['websocket']})
 s.on('connect',()=>connect(true));s.on('disconnect',()=>connect(false))
 let last=0
 s.on('change',(event:{sim:boolean,alerts:number})=>{
 if(event.sim!==sim)return
 void client.invalidateQueries()
 if(event.alerts&&Date.now()-last>15000){last=Date.now();const text=(sim?'Simulation · ':'')+event.alerts+' new alerts';message(text)
 if('Notification' in window&&Notification.permission==='granted')new Notification(text)}
 })
 return ()=>{s.disconnect()}
 },[user,sim])
 const run:Run=async(key,body)=>{
 try{
 const value=await api<Row>(key,body)
 if(key==='auth/logout'&&body?.id===user.sid){exit();return}
 if(key==='reports'){
 const format=body?.format
 if(format==='CSV'||format==='JSON')save('cybershield.'+format.toLowerCase(),String(value.csv??JSON.stringify(value,null,2)))
 else if(format==='PDF')save('cybershield.pdf',reportPdf(value))
 else{show(JSON.stringify(value,null,2));setTimeout(()=>window.print(),250)}
 }else if(!body||key==='rules/test')show(JSON.stringify(value,null,2))
 else show('')
 message(key==='reports'?'Report prepared':value.accepted!==undefined?String(value.accepted)+' indicators imported':key==='events'?'Events processed':key.startsWith('incidents')?'Incident saved':body?'Changes saved':'Request completed');await client.invalidateQueries()
 }catch(err){message(String(err))}
 }
 if(!current)return <Navigate to="/dashboard" replace/>
 const data=query.data
 return <div className={light?'light shell':'shell'}>
 <aside className={menu?'open':''}><h2><ShieldCheck/> CyberShield</h2><small>Operations center</small>
 {nav.map(([key,label,Icon])=><NavLink key={key} to={'/'+key} end onClick={()=>toggle(false)}><Icon size={17}/>{label}</NavLink>)}
 <p>{user.email}<br/>{user.role}</p><Button variant="outline" onClick={async()=>{try{await api('auth/logout',{});exit()}catch{message('Sign out failed. Retry.')}}}>Sign out</Button></aside>
 <main><header><button onClick={()=>toggle(!menu)} aria-label="Menu"><Menu/></button><span>{online?'● Connected':'○ Reconnecting'}</span>
 <Button variant="outline" onClick={()=>theme(!light)}>Theme</Button>
 <button onClick={()=>void run('auth/sessions')}>Sessions</button>
 <button onClick={()=>{const id=prompt('Session ID to revoke');if(id)void run('auth/logout',{id})}}>Revoke session</button>
 <button onClick={()=>{if('Notification'in window)void Notification.requestPermission()}}>Enable notifications</button>
 <select aria-label="Dataset" value={String(sim)} onChange={e=>scope(e.target.value==='true')}>{!demo&&<option value="false">Live records</option>}<option value="true">SIMULATION</option></select></header>
 <h1>{current[1]}</h1>
 {admin&&!sim&&path==='monitoring'&&<article><h2>Optional collectors</h2>
 {Object.entries({integrity:'Hash API and web package manifests, Prisma schema and web index.html',network:'Read aggregate Windows IPv4 TCP statistics',events:'Read sanitized data/inbox/events.json',windows:'Read Windows metadata export data/inbox/windows.json'}).map(([mode,label])=><div className="toolbar" key={mode}><span className="mr-auto">{label}</span>
 {['start','pause','stop'].map(action=><Button key={action} variant="outline" onClick={()=>{
 if(action==='start'&&!window.confirm('Authorize every 30 seconds? '+label))return
 void run('monitoring',{mode,action,approved:action==='start'})
 }}>{action}</Button>)}</div>)}</article>}
 {sim&&<p className="warning">SIMULATION · Training events only. Indicators are isolated. Rules and administration are shared.</p>}
 {sim&&(path==='dashboard'||path==='monitoring')&&data&&!Array.isArray(data)&&!!data.training&&
 <SimulationPanel key={JSON.stringify([(data.training as Training).scenario,(data.training as Training).seconds])} training={data.training as Training} admin={admin}/>}
 {sim&&['events','settings'].includes(path)&&<NavLink className="underline" to="/dashboard">Open Simulation Control Panel</NavLink>}
 <div className="toolbar">
 {['events','detections','alerts','incidents','intelligence','audit'].includes(path)&&<input placeholder="Search records" aria-label="Search" value={q} onChange={e=>{search(e.target.value);turn(1)}}/>}
 <select aria-label="Date range" value={days} onChange={e=>range(+e.target.value)}>{[1,7,30,90,365].map(n=><option key={n} value={n}>Last {n} days</option>)}</select>
 {['events','alerts','incidents','reports'].includes(path)&&<select aria-label="Severity" value={severity} onChange={e=>{level(e.target.value);turn(1)}}><option value="">All severities</option>{levels.map((name,i)=><option key={name} value={i}>{name}</option>)}</select>}
 <button onClick={()=>sort(order==='asc'?'desc':'asc')}>{order==='asc'?'Oldest first':'Newest first'}</button>
 <Button onClick={()=>void query.refetch()}>Refresh</Button></div>
 {write&&['alerts','incidents'].includes(path)&&<Button variant="outline" onClick={()=>void run('assets/assignees')}>Available assignee IDs</Button>}
 <div role="status">{msg}</div>
 {result&&<article className="result"><button onClick={()=>show('')}>Dismiss</button><pre>{result}</pre></article>}
 {path==='events'&&write&&!sim&&<Form {...{run,path}} label="Submit or import events"/>}
 {['users','rules','intelligence','incidents'].includes(path)&&write&&(admin||!['users','rules'].includes(path))&&<Form {...{run,path}} extra={['incidents','intelligence'].includes(path)?{sim}:{}} label={'Add · '+current[1]}/>}
 {path==='reports'&&<Form {...{run,path}} extra={filters()} label="Export report"/>}
 {path==='audit'&&<Button onClick={()=>void run('audit/verify')}>Verify chain</Button>}
 {path==='settings'&&<><Form run={run} path="settings" label="Retention days"/><Form run={run} path="settings/prune" label="Prune eligible records"/>{!demo&&<><Form run={run} path="collectors" label="Configure application source"/><Button onClick={()=>void run('collectors')}>Collector history</Button><Assets run={run} sim={sim}/></>}</>}
 {path==='monitoring'&&admin&&!sim&&<div className="toolbar">{['start','pause','stop'].map(action=><Button key={action} onClick={()=>{
 if(action==='start'&&!confirm('Authorize read-only host and interface samples every 30 seconds?'))return
 void run('monitoring',{mode:'host',approved:true,action})
 }}>{action} host sampling</Button>)}</div>}
 {query.isLoading?'Loading…':query.error?String(query.error):Array.isArray(data)?<Table rows={data} {...{path,sim,admin,run,write}}/>:data&&path==='dashboard'?<Overview data={data}/>:data&&Object.entries(data).filter(([key])=>key!=='training').map(([key,v])=><div key={key}><h2>{key}</h2>{Array.isArray(v)?<Table rows={v}/>:<pre>{JSON.stringify(v,null,2)}</pre>}</div>)}
 {['events','detections','alerts','incidents','monitoring','monitoring/network','intelligence','reports','audit'].includes(path)&&<footer><button disabled={page===1} onClick={()=>turn(page-1)}>Previous</button> Page {page} <button onClick={()=>turn(page+1)}>Next</button></footer>}
 </main></div>
}
createRoot(document.getElementById('root')!).render(<QueryClientProvider client={client}><BrowserRouter><Root/></BrowserRouter></QueryClientProvider>)
