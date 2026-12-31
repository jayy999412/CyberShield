import {cloudSecrets} from './cloud-secrets'
import {randomBytes} from 'node:crypto'
import {DatabaseSync} from 'node:sqlite'
import {readFileSync,unlinkSync} from 'node:fs'
import request from 'supertest'
import {io} from 'socket.io-client'

const origin='https://demo.example.invalid'
const random=()=>randomBytes(32).toString('hex')
const account={email:'cloud@example.invalid',password:random()}

test('cloud sandbox: bootstrap, permissions, synthetic investigation, reports and audit', async()=>{
  if(process.env.NODE_ENV!=='test')throw Error('Only run against test storage')
  Object.assign(process.env,{CYBERSHIELD_CLOUD:'true',PORT:'3010',WEB_ORIGIN:origin,JWT_SECRET:random(),ADMIN_SETUP_CODE:randomBytes(32).toString('base64')})
  const {create}=jest.requireActual<typeof import('./main')>('./main')
  const {file,db,testing,cloud}=jest.requireActual<typeof import('./security')>('./security')
  if(!cloud||!testing||!/test-[0-9a-f]{20}\.db$/.test(file))throw Error('Isolated test database required')
  const sqlite=new DatabaseSync(file)
  sqlite.exec(readFileSync('prisma/migrations/001_initial/migration.sql','utf8'))
  sqlite.exec("INSERT INTO ThreatIndicator(id,type,value,category,source,confidence,severity,first,last,expires,active) VALUES('old','IP','192.0.2.11','fixture','fixture',90,2,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,1)")
  sqlite.exec(readFileSync('prisma/migrations/002_scope/migration.sql','utf8'))
  expect(sqlite.prepare("SELECT sim FROM ThreatIndicator WHERE id='old'").get()).toEqual({sim:null})
  expect(sqlite.prepare('PRAGMA foreign_key_check').all()).toEqual([])
  sqlite.close()
  const instance=await create()
  const {app,io:server}=instance
  await app.listen(0,'127.0.0.1')
  const http=request(app.getHttpServer())
  let token=''
  const post=(path:string,body:object)=>http.post('/api/v1/'+path).set('Origin',origin).set('X-CyberShield','1').set('Authorization','Bearer '+token).send(body)
  const get=(path:string)=>http.get('/api/v1/'+path).set('Origin',origin).set('Authorization','Bearer '+token).expect(200)
  try{
    const guest=await post('guest/session',{}).expect(201)
    expect(guest.headers['set-cookie']).toBeUndefined()
    expect(guest.body.expires-Date.now()).toBeLessThanOrEqual(600000)
    const bearer='Bearer '+guest.body.ticket
    const snapshot='/api/v1/guest/snapshot'
    await http.get(snapshot).expect(401)
    await http.get(snapshot).set('Authorization',bearer+'x').expect(401)
    await http.get(snapshot+'?sim=false').set('Authorization',bearer).expect(400)
    const data=await http.get(snapshot).set('Authorization',bearer).expect(200)
    expect(data.body.synthetic).toBe(true)
    expect(data.body.cases).toHaveLength(3)
    expect(JSON.stringify(data.body)).not.toMatch(/password|secret|@|token|hidden fixture/i)
    for(const path of ['users','settings','audit','audit/verify','auth/me','auth/sessions','dashboard','events','detections','alerts','incidents','reports','monitoring','intelligence','assets','rules','collectors']){
      await http.get('/api/v1/'+path).set('Authorization',bearer).expect(403)
    }
    for(const path of ['auth/setup','auth/login','auth/refresh','auth/logout','users','users/update','events','alerts','incidents','reports','monitoring','intelligence','rules','settings']){
      await http.post('/api/v1/'+path).set('X-CyberShield','1').set('Authorization',bearer).send({sim:true}).expect(403)
    }
    await http.post(snapshot).set('X-CyberShield','1').set('Authorization',bearer).send({}).expect(403)
    await http.delete('/api/v1/guest/snapshot').set('Authorization',bearer).expect(403)
    expect(await db.auditLog.count()).toBe(0)
    expect(await db.refreshToken.count()).toBe(0)
    expect(await db.user.count()).toBe(0)
    for(let i=0;i<9;i++)await post('guest/session',{}).expect(201)
    await post('guest/session',{}).expect(429)
    const health=await get('health')
    expect(health.body.database).toBe('ok')
    expect(health.headers['access-control-allow-origin']).toBe(origin)
    expect(health.headers['x-content-type-options']).toBe('nosniff')
    await http.get('/api/v1/health').set('Origin','https://other.example.invalid').expect(403)
    await http.post('/api/v1/auth/setup').send(account).expect(403)
    await http.get('/api/docs').expect(404)
    await post('auth/setup',{...account,code:random()}).expect(403)
    await post('auth/setup',{...account,code:process.env.ADMIN_SETUP_CODE}).expect(201)
    for(let n=0;n<3;n++)await post('auth/setup',{...account,code:random()}).expect(403)
    const limited=await post('auth/setup',{...account,code:random()}).expect(429)
    expect(limited.body.message).toMatch(/wait/i)
    expect(JSON.stringify(await db.auditLog.findMany()).includes(process.env.ADMIN_SETUP_CODE!)).toBe(false)
    const login=await post('auth/login',account).expect(201)
    token=login.body.access
    const cookie=login.get('Set-Cookie')![0]!
    for(const flag of ['HttpOnly','Secure','SameSite=Strict'])expect(cookie.includes(flag)).toBe(true)
    const admin=(await get('auth/me')).body.id
    for(const mode of ['host','integrity','events','windows','network']){
      await post('monitoring',{mode,action:'start',approved:true}).expect(403)
    }
    await post('events',{rows:[]}).expect(403)
    await post('collectors',{name:'test',active:true}).expect(403)
    await http.get('/api/v1/collectors').set('Authorization','Bearer '+token).expect(403)
    await post('incidents',{sim:false}).expect(403)
    await post('alerts',{sim:false}).expect(403)
    const bad=await post('intelligence',{sim:true,format:'json',content:'[{}]'}).expect(400)
    expect(bad.body.message).toContain('type')
    expect(bad.body.requestId).toBeTruthy()
    const analyst={email:'analyst@example.invalid',password:random()}
    const user=await post('users',{...analyst,role:'SOC Analyst'}).expect(201)
    const access=(await post('auth/login',analyst).expect(201)).body.access
    await post('settings',{days:50}).set('Authorization','Bearer '+access).expect(403)
    await post('users/update',{id:user.body.id,role:'Security Viewer',active:false}).expect(201)
    await http.get('/api/v1/auth/me').set('Authorization','Bearer '+access).expect(401)
    await post('auth/login',analyst).expect(401)
    await post('users/update',{id:user.body.id,role:'Security Viewer',active:true}).expect(201)
    const content=JSON.stringify([{type:'IP',value:'192.0.2.11',category:'exercise',source:'lab',severity:3,confidence:92,first:new Date(),last:new Date(),expires:new Date(Date.now()+600000)}])
    await post('intelligence',{format:'json',content,sim:true}).expect(201)
    await post('intelligence',{format:'json',content,sim:true}).expect(409)
    const sample=(scenario:string)=>post('monitoring',{mode:'simulation',action:'sample',scenario}).expect(201)
    const socket=io(await app.getUrl(),{autoConnect:false,transports:['websocket'],extraHeaders:{Origin:origin},auth:{token},reconnection:false})
    try{
      await new Promise<void>((ok,fail)=>{socket.once('connect',ok);socket.once('connect_error',fail);socket.connect()})
      const changed=new Promise<{sim:boolean,alerts:number}>(ok=>socket.once('change',ok))
      await sample('login_failed')
      expect((await changed).alerts).toBeGreaterThan(0)
    }finally{socket.close()}
    await sample('network_suspicious')
    await sample('resource_high')
    await sample('collector_down')
    expect((await get('monitoring/network?sim=true')).body.timeline.length).toBeGreaterThan(0)
    expect((await get('monitoring?sim=true')).body.jobs).toEqual([])
    expect((await get('dashboard?sim=true')).body.metrics.failures).toBe(5)
    expect(await db.securityEvent.count({where:{sim:false}})).toBe(0)
    // Intentionally mis-scoped fixtures in the disposable database only.
    const older=new Date('2001-01-01')
    const asset=await db.asset.create({data:{host:'isolated-fixture',sim:false,criticality:1}})
    const source=await db.logSource.create({data:{name:'isolated-fixture',kind:'fixture',sim:false,active:true}})
    await db.securityEvent.create({data:{created:older,occurred:new Date(),sim:false,type:'resource_high',category:'health',message:'hidden fixture',severity:2,assetId:asset.id,logSourceId:source.id,src:'',dst:'',username:'',fingerprint:random(),metadata:'{}',status:'processed'}})
    await db.systemMetric.create({data:{created:older,cpu:1,ram:1,disk:1,latency:1,uptime:1,details:'hidden fixture'}})
    expect((await get('monitoring/network?sim=false')).body.interfaces).toBeNull()
    expect((await get('monitoring?sim=false')).body).toMatchObject({metrics:[],sources:[],jobs:[]})
    expect((await get('dashboard?sim=false')).body).toMatchObject({health:null,collectors:[],metrics:{failures:5}})
    for(const path of ['assets','events','alerts','detections','intelligence','incidents']){
      const records=(await get(path+'?sim=false')).body
      expect(records.length).toBeGreaterThan(0)
      expect(records.every((row:{sim:boolean})=>row.sim===true)).toBe(true)
    }
    await post('settings',{days:30}).expect(201)
    await post('settings/prune',{confirm:'PRUNE'}).expect(201)
    expect(await db.systemMetric.count()).toBe(1)
    expect(await db.securityEvent.count({where:{sim:false}})).toBe(1)
    const a=(await get('alerts?sim=true')).body[0]
    await post('alerts',{id:a.id,sim:true,assigned:admin,suppressed:false,status:'Investigating'}).expect(201)
    const item=await post('incidents',{title:'Training',alerts:[a.id],sim:true}).expect(201)
    for(const status of ['Assigned','Investigating','Containment Recommended','Remediation Recommended','Resolved','Closed']){
      await post('incidents/update',{id:item.body.id,assigned:admin,status,sim:true,severity:2,note:'Reviewed',summary:'Synthetic',remediation:'Review evidence'}).expect(201)
    }
    const result=(await get('incidents?sim=true')).body.find((row:{id:string})=>row.id===item.body.id)
    expect(result.status).toBe('Closed')
    expect(result.rowsIncidentHistory).toHaveLength(7)
    for(const kind of ['Daily','Weekly','Network','Detection','Authentication','Incident','Health']){
      const report=await post('reports',{kind,sim:'true',format:'JSON'}).expect(201)
      if(kind==='Health'){
        expect(report.body.rows).toHaveLength(3)
        expect(report.body.summary.health).toMatchObject({resourceWarnings:2,interruptions:1})
      }
      expect(report.body.summary.scope).toBe('SIMULATION')
    }
    const healthCsv=await post('reports',{kind:'Health',sim:'false',format:'CSV'}).expect(201)
    expect(healthCsv.body.csv).toContain('resource_high')
    expect(healthCsv.body.csv).not.toContain('hidden fixture')
    const csv=await post('reports',{kind:'Incident',sim:'true',format:'CSV'}).expect(201)
    expect(csv.body.csv).toContain('Closed')
    expect((await get('audit/verify')).body.valid).toBe(true)
    await post('auth/logout',{}).expect(201)
    await http.get('/api/v1/auth/me').set('Authorization','Bearer '+token).expect(401)
  }finally{
    await server.close()
    await app.close()
    await db.$disconnect()
    unlinkSync(file)
  }
},60000)

test('cloud setup rejects weak, reused and missing secrets with safe diagnostics',()=>{
 const secret=random()
 for(const [key,code] of [['',random()],['x'.repeat(64),random()],[random(),'short'],[secret,secret],[secret,secret.slice(0,32)]] as const){
   expect(()=>cloudSecrets({JWT_SECRET:key,ADMIN_SETUP_CODE:code})).toThrow(/^(Use a random (JWT_SECRET|ADMIN_SETUP_CODE) .+|Generate independent signing and setup secrets)$/)
 }
})
