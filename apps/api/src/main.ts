import 'reflect-metadata'
import {NestFactory,APP_GUARD} from '@nestjs/core'
import {Module,Controller,Get,ValidationPipe,HttpException,ArgumentsHost} from '@nestjs/common'
import {ThrottlerModule,ThrottlerGuard} from '@nestjs/throttler'
import {DocumentBuilder,SwaggerModule} from '@nestjs/swagger'
import {Server} from 'socket.io'
import helmet from 'helmet'
import {json,Request,Response,NextFunction} from 'express'
import {randomUUID} from 'node:crypto'
import {ZodError} from 'zod'
import {Guest} from './guest'
import {Auth} from './auth'
import {Operations} from './operations'
import {Monitor,stop} from './monitor'
import {Admin} from './admin'
import {serial,db,drain,Guard,setup,origin,cloud,port,authenticate,testing} from './security'
import {attach,initialize,ingest} from './pipeline'
@Controller()
class Health{
 @Get('health') async check(){
 const start=performance.now()
 await db.$queryRaw`SELECT 1`
 return {application:'ok',database:'ok',latencyMs:performance.now()-start}
 }
}
@Module({imports:[ThrottlerModule.forRoot([{ttl:60000,limit:120}])],controllers:[Health,Guest,Auth,Operations,Monitor,Admin],providers:[{provide:APP_GUARD,useClass:ThrottlerGuard},{provide:APP_GUARD,useClass:Guard}]})
class App{}
export async function create(){
 const app=await NestFactory.create(App,{bodyParser:false,logger:false})
 app.getHttpAdapter().getInstance().set('case sensitive routing',true)
 app.setGlobalPrefix('api/v1')
 app.use(helmet())
 app.enableCors({origin,credentials:true})
 app.use((r:Request,res:Response,next:NextFunction)=>{
 res.setHeader('X-Request-ID',randomUUID());res.setHeader('Cache-Control','no-store')
 // Reject demo tickets before account throttling, refresh cookies and local telemetry.
 if(r.headers.authorization?.startsWith('Bearer guest_')&&
    !(r.method==='GET'&&r.path==='/api/v1/guest/snapshot'))return res.sendStatus(403)
 if((r.headers.origin&&r.headers.origin!==origin)||(!cloud&&!testing&&r.headers.host!=='127.0.0.1:3010')||(r.method==='POST'&&(!r.is('application/json')||r.headers['x-cybershield']!=='1')))return res.sendStatus(403)
 next()
 })
 let count=0,denied=0,since=Date.now()
 app.use((r:Request,res:Response,next:NextFunction)=>{
 if(!cloud&&!testing&&r.path.startsWith('/api/v1/')&&!r.path.startsWith('/api/v1/guest/')){
 if(Date.now()-since>=60000){since=Date.now();count=denied=0}
 const record=(type:string)=>{void serial(()=>ingest([{type,category:'api',message:'Local API threshold crossed',severity:2}],false,'CyberShield')).catch(()=>undefined)}
 if(++count===100)record('api_burst')
 res.on('finish',()=>{if([401,403].includes(res.statusCode)&&++denied===4)record('denial_burst')})
 }
 next()
 })
 app.use(json({limit:'128kb'}))
 app.use((err:{status?:number},_r:Request,res:Response,_next:NextFunction)=>{
 res.status(err.status===413?413:400).json({message:'Invalid request body',requestId:res.getHeader('X-Request-ID')})
 })
 app.useGlobalPipes(new ValidationPipe({whitelist:true,forbidNonWhitelisted:true,transform:true}))
 app.useGlobalFilters({catch(error:unknown,host:ArgumentsHost){
 const res=host.switchToHttp().getResponse<Response>()
 const status=error instanceof HttpException?error.getStatus():error instanceof ZodError?400:(error as {code?:string}).code==='P2002'?409:(error as {code?:string}).code==='P2025'?404:500
 const issue=error instanceof ZodError?error.issues[0]:undefined
 const path=issue?.path.filter(k=>typeof k==='number'||/^[a-zA-Z]{1,30}$/.test(String(k))).join('.')
 const messages:Record<number,string>={400:path?'Check '+path+' for a missing or invalid value.':'Check required fields, data format and date order.',401:'Sign in again or check your credentials.',403:'Access denied. Check permissions or setup code.',404:'Record unavailable in this dataset.',409:'Duplicate record or invalid transition. Refresh and check the current status and assignee.',429:'Too many requests. Wait before retrying.'}
 res.status(status).json({status,message:messages[status]??'Request could not be completed.',requestId:res.getHeader('X-Request-ID')})
 }})
 const config=new DocumentBuilder().setTitle('CyberShield').setVersion('1').addBearerAuth().build()
 if(!cloud)SwaggerModule.setup('api/docs',app,SwaggerModule.createDocument(app,config))
 const io=new Server(app.getHttpServer(),{cors:{origin},allowRequest:(req,cb)=>cb(null,req.headers.origin===origin),maxHttpBufferSize:8192})
 io.use(async(s,next)=>{
 try{await authenticate(s.handshake.auth.token);next()}catch{next(Error('Unauthorized'))}
 })
 io.on('connection',s=>{
 const timer=setInterval(()=>{void authenticate(s.handshake.auth.token).catch(()=>s.disconnect(true))},10000)
 s.on('disconnect',()=>clearInterval(timer))
 })
 attach(io)
 await initialize()
 await app.init()
 return {app,io}
}
async function main(){
 const {app,io}=await create()
 await app.listen(port,cloud?'0.0.0.0':'127.0.0.1')
 if(!cloud&&!await db.user.count())console.log('One-time administrator setup code:',setup)
 async function shutdown(){stop();await io.close();await app.close();await drain()}
 process.once('SIGINT',shutdown);process.once('SIGTERM',shutdown)
}
if(require.main===module){
 if(testing)throw Error('Test environment cannot start the persistent service')
 void main()
}
