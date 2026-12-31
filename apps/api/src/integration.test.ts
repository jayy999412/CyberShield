import {DatabaseSync} from 'node:sqlite'
import {readFileSync,unlinkSync} from 'node:fs'
import {randomBytes} from 'node:crypto'
import request from 'supertest'
import {io} from 'socket.io-client'
import {stopSimulation} from './simulation'
import {create} from './main'
import {db,file,origin,setup,testing} from './security'
import {ingest,eventSchema} from './pipeline'
import {score,canMove,csv} from './domain'
jest.setTimeout(30000)
let instance:Awaited<ReturnType<typeof create>>
let bearer='',cookie=''
const credentials={email:'admin@example.invalid',password:randomBytes(24).toString('hex')}
beforeAll(async()=>{
 if(!testing||!file.endsWith('.db')||!file.includes('test-'))throw Error('Require isolated database')
 const sqlite=new DatabaseSync(file)
 sqlite.exec(readFileSync('prisma/migrations/001_initial/migration.sql','utf8'))
 sqlite.exec(readFileSync('prisma/migrations/002_scope/migration.sql','utf8'))
 sqlite.close()
 instance=await create()
 await instance.app.listen(0,'127.0.0.1')
})
afterAll(async()=>{
 stopSimulation()
 if(!instance)return
 await instance.io.close();await instance.app.close();await db.$disconnect()
 if(testing&&/test-[0-9a-f]{20}\.db$/.test(file))unlinkSync(file)
})
function post(path:string,body:object){
 return request(instance.app.getHttpServer()).post('/api/v1/'+path).set('X-CyberShield','1').set('Authorization','Bearer '+bearer).send(body)
}
test('bootstrap, login, rotation and family reuse detection',async()=>{
 await post('auth/setup',{...credentials,code:'wrong'}).expect(403)
 await post('auth/setup',{...credentials,code:setup}).expect(201)
 await post('auth/setup',{...credentials,code:setup}).expect(409)
 const login=await post('auth/login',credentials).expect(201)
 cookie=login.get('Set-Cookie')![0]!.split(';')[0]!
 const rotated=await post('auth/refresh',{}).set('Cookie',cookie).expect(201)
 expect(rotated.body.access).not.toBe(login.body.access)
 await post('auth/refresh',{}).set('Cookie',cookie).expect(401)
 await request(instance.app.getHttpServer()).get('/api/v1/auth/me').set('Authorization','Bearer '+rotated.body.access).expect(401)
 bearer=(await post('auth/login',credentials).expect(201)).body.access
})
test('event normalization, uniqueness, training separation and rule correlation',async()=>{
 const row={occurred:new Date().toISOString(),message:'password=private',type:'login_failed',host:'lab',severity:'3'}
 expect(eventSchema.parse(row)).toMatchObject({severity:3,message:'[redacted]'})
 await post('events',{rows:[row,row]}).expect(201).expect(r=>expect(r.body.duplicates).toBe(1))
 await ingest(Array.from({length:6},(_,i)=>({...row,occurred:new Date(Date.now()-50+i)})),true,'Simulator')
 expect(await db.alert.count({where:{sim:true}})).toBe(1)
 expect(await db.alert.count({where:{sim:false}})).toBe(0)
 expect(await db.asset.count({where:{host:'lab'}})).toBe(2)
 await expect(db.asset.create({data:{host:'lab',criticality:1,sim:false}})).rejects.toMatchObject({code:'P2002'})
})
test('server denies viewer mutations and audit exports',async()=>{
 const viewer={...credentials,email:'viewer@example.invalid'}
 await post('users',{...viewer,role:'Security Viewer'}).expect(201)
 const token=(await post('auth/login',viewer)).body.access
 await post('monitoring',{mode:'simulation',action:'sample'}).set('Authorization','Bearer '+token).expect(403)
 await post('events',{rows:[]}).set('Authorization','Bearer '+token).expect(403)
 await post('reports',{kind:'Audit',format:'JSON'}).set('Authorization','Bearer '+token).expect(403)
})
test('socket rejects untrusted JWT',async()=>{
 const url=await instance.app.getUrl()
 const socket=io(url,{extraHeaders:{Origin:origin},transports:['websocket'],auth:{token:'invalid'},reconnection:false})
 try{await new Promise<void>((resolve,reject)=>{socket.on('connect',()=>reject(Error('accepted')));socket.on('connect_error',e=>e.message==='Unauthorized'?resolve():reject(e))})}finally{socket.close()}
})
test('all console pages require a session and load with an administrator token',async()=>{
 for(const path of ['dashboard','events','detections','alerts','incidents','monitoring','monitoring/network','intelligence','rules','reports','audit','users','settings']){
 const client=request(instance.app.getHttpServer())
 await client.get('/api/v1/'+path).expect(401)
 await client.get('/api/v1/'+path).set('Authorization','Bearer '+bearer).expect(200)
 }
})
test('collector consent is required even for an administrator',async()=>{
 for(const mode of ['host','windows','events','network','integrity']){
 await post('monitoring',{mode,action:'start'}).expect(403)
 }
})
test('authenticated socket receives a single deduplicated training alert',async()=>{
 const socket=io(await instance.app.getUrl(),{autoConnect:false,extraHeaders:{Origin:origin},transports:['websocket'],auth:{token:bearer},reconnection:false})
 try{
 await new Promise<void>((resolve,reject)=>{
 socket.once('connect',resolve)
 socket.once('connect_error',reject)
 socket.connect()
 })
 const received=new Promise<unknown>(resolve=>socket.once('change',resolve))
 const row={type:'file_changed',message:'Synthetic manifest change',host:'test-node',category:'integrity',severity:3}
 const result=await ingest([row,row],true,'Simulator')
 expect(result.alerts).toBe(1)
 expect(await received).toEqual({sim:true,alerts:1})
 }finally{socket.close()}
})
test('score bounds, transition and spreadsheet safety',()=>{
 expect(score(4,100,1000,5,20,20,true).score).toBe(100)
 expect(canMove('Detected','Closed')).toBe(false)
 expect(csv([{value:'=1'}])).toContain("'=1")
})
function get(path:string){
 return request(instance.app.getHttpServer()).get('/api/v1/'+path).set('Authorization','Bearer '+bearer).expect(200)
}
test('import, correlate, investigate and export from the isolated database',async()=>{
 const now=new Date()
 const hit={type:'IP',value:'192.0.2.109',category:'test',source:'fixture',confidence:90,severity:4,first:now,last:now,expires:new Date(+now+86400000)}
 await post('intelligence',{format:'json',content:JSON.stringify([hit])}).expect(201)
 const event={type:'network_event',category:'network',dst:hit.value,message:'Test fixture',occurred:now,host:'fixture'}
 await post('events',{rows:[event]}).expect(201)
 const network=await get('monitoring/network')
 expect(network.body.timeline[0].rowsIndicatorMatch).toHaveLength(1)
 const alert=(await get('alerts')).body[0]
 const assigned=(await get('auth/me')).body.id
 await post('alerts',{id:alert.id,status:'Acknowledged',assigned,sim:false,suppressed:false}).expect(201)
 const data={title:'Fixture investigation',alerts:[alert.id]}
 await post('incidents',{...data,sim:true}).expect(400)
 const item=(await post('incidents',{...data,sim:false}).expect(201)).body
 const update={id:item.id,sim:false,assigned,severity:3,note:'Reviewed',summary:'Synthetic test',remediation:'Review locally'}
 await post('incidents/update',{...update,status:'Closed'}).expect(409)
 await post('incidents/update',{...update,status:'Assigned'}).expect(201)
 expect((await get('dashboard')).body.metrics.open).toBe(1)
 const report=await post('reports',{kind:'Incident',format:'PDF'}).expect(201)
 expect(report.body.rows[0].rowsIncidentNote[0].text).toBe('Reviewed')
 expect((await get('audit/verify')).body.valid).toBe(true)
})
test('versioned rule edits and collector configuration without starting jobs',async()=>{
 const data={name:'Local policy',type:'app_error',threshold:2,seconds:60,cooldown:30,confidence:75,active:true}
 const {id}=(await post('rules',data).expect(201)).body
 await post('rules',{...data,id,threshold:3}).expect(201)
 expect((await post('rules/test',{id,type:'app_error',count:2}).expect(201)).body.triggered).toBe(false)
 expect(await db.detectionRuleVersion.count({where:{detectionRuleId:id}})).toBe(2)
 await post('collectors',{name:'Test source',active:true}).expect(201)
 await post('events',{source:'Test source',format:'text',content:'Service ready'}).expect(201)
 await post('settings',{days:30}).expect(201)
 expect((await get('monitoring')).body.jobs).toEqual([])
})
test('training scenarios generate scoped events, scores, alerts and an investigation',async()=>{
 const snapshot=async()=>({
   events:await db.securityEvent.count({where:{sim:false}}),
   alerts:await db.alert.count({where:{sim:false}}),
   incidents:await db.incident.count({where:{sim:false}}),
   metrics:await db.systemMetric.count()
 })
 const live=await snapshot()
 const before=(await get('dashboard?sim=true')).body.training
 expect(before.state).toBe('stopped')
 const scenarios=['login_success','login_failed','abnormal_auth','unauthorized','resource_high','file_changed','collector_down']
 let generated=before.generated
 for(const scenario of scenarios){
   const response=await post('monitoring',{mode:'simulation',action:'sample',scenario}).expect(201)
   generated+=({login_failed:5,unauthorized:4,resource_high:2} as Record<string,number>)[scenario]??1
   expect(response.body).toMatchObject({generated,state:'stopped'})
   const event=await db.securityEvent.findFirstOrThrow({where:{sim:true,type:scenario,assetIdRef:{host:'training-node'}},orderBy:{occurred:'desc'}})
   if(scenario!=='login_success'){
     const match=await db.detectionMatch.findFirstOrThrow({where:{sim:true,securityEventId:event.id,detectionRuleIdRef:{type:scenario}},include:{rowsAlert:true}})
     expect(match.score).toBeGreaterThan(0)
     expect(match.rowsAlert[0]?.sim).toBe(true)
   }
 }
 expect((await get('dashboard?sim=true')).body.training.generated).toBe(generated)
 expect((await get('dashboard')).body.training).toBeUndefined()
 expect(await db.incident.count({where:{sim:true,rowsIncidentAlert:{some:{alertIdRef:{sim:true}}}}})).toBeGreaterThan(0)
 expect(await snapshot()).toEqual(live)
})
test('one simulator timer, validated interval, pause, resume and stop',async()=>{
 const control=(action:string,extra={})=>post('monitoring',{mode:'simulation',action,...extra})
 await control('start',{seconds:1}).expect(400)
 await control('sample',{scenario:'unknown'}).expect(400)
 const first=await control('start',{seconds:3,scenario:'login_success'}).expect(201)
 expect(first.body.state).toBe('running')
 await control('start').expect(409)
 await control('sample').expect(409)
 const paused=await control('pause').expect(201)
 expect(paused.body.state).toBe('paused')
 await new Promise(resolve=>setTimeout(resolve,3300))
 expect((await get('monitoring?sim=true')).body.training.generated).toBe(paused.body.generated)
 await control('resume').expect(201)
 await new Promise(resolve=>setTimeout(resolve,3650))
 const stopped=await control('stop').expect(201)
 expect(stopped.body).toMatchObject({state:'stopped',step:0,generated:paused.body.generated+1})
 await control('resume').expect(409)
})

test('indicator matching and edits cannot cross data scopes',async()=>{
 const value='192.0.2.202'
 const content=JSON.stringify([{type:'IP',value,category:'test',source:'lab',confidence:75,severity:2,first:new Date(),last:new Date(),expires:new Date(Date.now()+600000)}])
 const add=(sim:boolean)=>post('intelligence',{sim,format:'json',content})
 await add(true).expect(201)
 const record={type:'application',message:'fixture',src:value}
 await ingest([record],false,'Manual')
 const a=await db.threatIndicator.findFirstOrThrow({where:{value,sim:true}})
 await post('intelligence/update',{id:a.id,sim:false,active:false,expires:a.expires}).expect(404)
 await add(false).expect(201)
 await ingest([record],true,'Simulator')
 expect(await db.indicatorMatch.count({where:{threatIndicatorIdRef:{value}}})).toBe(1)
 expect(await db.indicatorMatch.count({where:{threatIndicatorId:a.id,sim:true}})).toBe(1)
})
